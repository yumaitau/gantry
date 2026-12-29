//! Looks into files in a process of its own (`gantry --check-worker`): for markings, sensitive data and packages, to
//! open those with a password, and to show them to a reviewer.
//!
//! The process gets one job and the file through its input. It has no secrets of the server in its environment. Before
//! it looks at the file, it gives up its rights: on Linux it cannot open files or connections, start programs, or
//! signal others, and it has only so much memory and time. If it ends without an answer, the file is held.

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use anyhow::{bail, ensure, Context};
use gantry_core::checks::{set_worker, Answer, NotAnswered, Question};
use gantry_services::picture_text;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Semaphore, SemaphorePermit};
use tracing::warn;

use crate::cdr_sandbox::own_program;
use crate::error::{ApiError, ApiResult};
use crate::routes::look_inside;
use crate::safe_text;

/// A question can have lists of words and signers in it, and what is known already.
const LARGEST_QUESTION: usize = 32 << 20;
/// Lists take many times as much memory as they are long, once the server has read them.
const LARGEST_ANSWER: usize = 16 << 20;
/// The text of a whole file, for an assistant or a reviewer.
const LARGEST_TEXT: usize = 32 << 20;
/// All pictures that a reviewer sees at once, which are not read as part of the answer.
const LARGEST_PICTURES: usize = 256 << 20;
const MOST_FILES: usize = 2;
const MOST_SAID: u64 = 16 << 10;
/// How long a job may wait for others, if somebody waits for it.
const LONGEST_WAIT: Duration = Duration::from_secs(30);
/// The others can come after several that take very long. A file that is given up here is not looked into.
const LONGEST_WAIT_WITHOUT_HURRY: Duration = Duration::from_secs(2 * 60 * 60);
/// Characters that a process can add to a line of the log.
const MOST_LOGGED: usize = 300;

#[derive(Debug, Serialize, Deserialize)]
pub enum Job {
    Check(Box<Question>),
    Look(Box<look_inside::Asked>),
    Text(Box<safe_text::Asked>),
}

#[derive(Debug, Serialize, Deserialize)]
pub enum Done {
    Check(Answer),
    Look(Box<look_inside::Content>),
    Text(Box<safe_text::TextOfFile>),
    /// There is nothing to give, for a reason that whoever asked may know.
    Refused(String),
    /// It could not be done.
    Failed(String),
}

/// The job, and what the process has to know about this server.
#[derive(Debug, Serialize, Deserialize)]
struct Order {
    job: Job,
    largest_file: usize,
    /// The folder with the models that read words, and the time for each file.
    pictures: Option<(PathBuf, u64)>,
    seconds: u64,
    /// For pictures.
    threads: u64,
}

impl Job {
    fn kind(&self) -> &'static str {
        match self {
            Self::Check(question) => question.kind(),
            Self::Look(_) => "look",
            Self::Text(_) => "text",
        }
    }

    fn reads_pictures(&self) -> bool {
        match self {
            Self::Check(question) => question.reads_pictures(),
            Self::Look(_) | Self::Text(_) => true,
        }
    }

    /// How long the answer may be, and the file that comes with it.
    fn largest_answer(&self) -> (usize, usize) {
        let file = gantry_services::cdr::largest_file() / 4 * 5 + (1 << 20);
        match self {
            Self::Check(_) => (LARGEST_ANSWER, file),
            Self::Look(_) => (LARGEST_TEXT, LARGEST_PICTURES),
            Self::Text(_) => (LARGEST_TEXT, 0),
        }
    }

    fn work(self, files: &[Vec<u8>]) -> (Done, Option<Vec<u8>>) {
        let file = files.first().map(Vec::as_slice).unwrap_or_default();
        match self {
            Self::Check(question) => match question.answer(file) {
                Ok((answer, copy)) => (Done::Check(answer), copy),
                Err(why) => (Done::Failed(why), None),
            },
            Self::Look(asked) => match asked.answer(file, files.get(1).map(Vec::as_slice)) {
                Ok(mut content) => {
                    let pictures = content.take_pictures();
                    (Done::Look(Box::new(content)), Some(pictures))
                }
                Err(why) => (Done::Failed(why), None),
            },
            Self::Text(asked) => match asked.answer(file) {
                Ok(text) => (Done::Text(Box::new(text)), None),
                Err(safe_text::NoText::Refused(why)) => (Done::Refused(why), None),
                Err(safe_text::NoText::Failed(why)) => (Done::Failed(why), None),
            },
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// In the process
// ---------------------------------------------------------------------------------------------------------------------

fn read_piece(from: &mut impl Read, most: usize) -> anyhow::Result<Vec<u8>> {
    let mut length = [0; 4];
    from.read_exact(&mut length)?;
    let length = u32::from_be_bytes(length) as usize;
    ensure!(length <= most, "{length} bytes are too many");
    let mut piece = vec![0; length];
    from.read_exact(&mut piece)?;
    Ok(piece)
}

/// `gantry --check-worker`: do one job, and end.
pub fn run_check_worker_stdio() -> anyhow::Result<()> {
    let mut input = std::io::stdin().lock();
    let order: Order = serde_json::from_slice(&read_piece(&mut input, LARGEST_QUESTION)?)?;
    let mut count = [0; 1];
    input.read_exact(&mut count)?;
    ensure!(usize::from(count[0]) <= MOST_FILES, "too many files");
    let most = (crate::config::MOST_FILE_MIB as usize + 1) << 20;
    let files: Vec<Vec<u8>> = (0..count[0])
        .map(|_| read_piece(&mut input, most))
        .collect::<anyhow::Result<_>>()?;
    drop(input);

    gantry_services::cdr::set_largest_file(order.largest_file);
    // It is what the kernel stops first if there is no memory left, and not the server.
    let _ = std::fs::write("/proc/self/oom_score_adj", "1000");
    let has_threads = order.pictures.is_some();
    if let Some((folder, seconds)) = &order.pictures {
        picture_text::enable(folder, Duration::from_secs(*seconds))?;
        picture_text::start_threads();
    }
    let size = files.iter().map(Vec::len).sum();
    let threads = if has_threads { order.threads.max(1) } else { 1 };
    crate::cdr_sandbox::limit_process(order.seconds * threads + 5, memory_for(size, has_threads))?;
    match has_threads {
        true => crate::seccomp::lock_down_all_threads()?,
        false => crate::seccomp::apply_worker_seccomp()?,
    }

    let (done, copy) = order.job.work(&files);
    let done = serde_json::to_vec(&done)?;
    let mut output = std::io::stdout().lock();
    output.write_all(&u32::try_from(done.len())?.to_be_bytes())?;
    output.write_all(&done)?;
    output.write_all(&[u8::from(copy.is_some())])?;
    if let Some(copy) = copy {
        output.write_all(&u32::try_from(copy.len())?.to_be_bytes())?;
        output.write_all(&copy)?;
    }
    output.flush()?;
    Ok(())
}

/// What a job may take: the text of a file is there several times, as it is written and as it looks.
fn memory_for(size: usize, reads_pictures: bool) -> u64 {
    let for_file = (512 << 20).max((256 << 20) + 8 * size as u64);
    // The models, a large picture, and what each thread sets aside.
    let for_pictures = if reads_pictures { 768 << 20 } else { 0 };
    for_file + for_pictures
}

// ---------------------------------------------------------------------------------------------------------------------
// In the server
// ---------------------------------------------------------------------------------------------------------------------

/// How long a job may take, apart from what depends on the size of the file and its pictures.
static SECONDS: OnceLock<u64> = OnceLock::new();

/// Do all jobs in processes of their own from now on, and give each this many seconds.
pub fn turn_on(seconds: u64) {
    let _ = SECONDS.set(seconds.clamp(1, 3600));
    set_worker(Arc::new(|question, file| {
        // How long pictures may take depends on who asks, which only counts until this returns.
        let kind = question.kind();
        let order = Order::new(Job::Check(Box::new(question)), file.len());
        let has_time = picture_text::has_time();
        Box::pin(async move {
            match in_process(order, vec![file], has_time).await? {
                (Done::Check(answer), copy) => Ok((answer, copy)),
                (Done::Failed(why), _) => {
                    let why = for_the_log(kind, &why);
                    warn!(?why, "a process could not look into a file");
                    Err(NotAnswered::Stopped(
                        "the process could not do what it was asked for".to_string(),
                    ))
                }
                _ => Err(NotAnswered::Stopped(
                    "the process gave another answer than it was asked for".to_string(),
                )),
            }
        })
    }));
}

impl Order {
    fn new(job: Job, size: usize) -> Self {
        let pictures = picture_text::for_another_process().filter(|_| job.reads_pictures());
        let for_pictures = pictures.as_ref().map_or(0, |(_, time)| time.as_secs());
        Self {
            job,
            largest_file: gantry_services::cdr::largest_file(),
            seconds: SECONDS.get().unwrap_or(&120) + (size >> 20) as u64 + for_pictures,
            pictures: pictures.map(|(folder, time)| (folder, time.as_secs())),
            threads: std::thread::available_parallelism().map_or(1, |it| it.get().min(8) as u64),
        }
    }
}

/// Do a job that is about what somebody sees, and not about whether a file may go.
pub(crate) async fn done(job: Job, files: Vec<Vec<u8>>) -> ApiResult<Done> {
    let size = files.iter().map(Vec::len).sum();
    let done = if SECONDS.get().is_some() {
        in_process(Order::new(job, size), files, false)
            .await
            .map_err(as_api_error)?
    } else {
        let work = tokio::task::spawn_blocking(move || job.work(&files));
        work.await
            .map_err(|_| cannot_be_read("a program that read it failed"))?
    };
    match done {
        (Done::Failed(why), _) => Err(ApiError::BadRequest(why)),
        (Done::Refused(why), _) => Err(ApiError::Forbidden(why)),
        (Done::Look(mut content), Some(pictures)) => {
            let is_right = content.put_back(&pictures);
            is_right
                .then_some(Done::Look(content))
                .ok_or_else(|| cannot_be_read("the process gave pictures that cannot be shown"))
        }
        (done, _) => Ok(done),
    }
}

pub(crate) fn as_api_error(why: NotAnswered) -> ApiError {
    match why {
        NotAnswered::Busy => ApiError::ServiceUnavailable(why.to_string()),
        NotAnswered::Stopped(why) => cannot_be_read(&why),
    }
}

pub(crate) fn cannot_be_read(why: &str) -> ApiError {
    ApiError::BadRequest(format!("The file could not be read: {why}"))
}

/// The memory that this server may use.
fn memory_here() -> u64 {
    let read = |path: &str| std::fs::read_to_string(path).ok();
    let of_container = read("/sys/fs/cgroup/memory.max").and_then(|it| it.trim().parse().ok());
    let of_computer = read("/proc/meminfo").and_then(|it| {
        let line = it.lines().find(|line| line.starts_with("MemTotal:"))?;
        let kilobytes: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
        Some(kilobytes << 10)
    });
    let known = [of_container, of_computer].into_iter().flatten().min();
    known.unwrap_or(16 << 30)
}

/// Memory is given out in pieces of this size.
const PIECE: u64 = 256 << 20;

/// Who may start now. All jobs together may take five eighths of the memory: else the kernel could stop the server for
/// what they do. Those that nobody waits for, which can take very long, leave room for one of the others.
struct Turns {
    all: Semaphore,
    without_hurry: Semaphore,
    pieces: u32,
    pieces_without_hurry: u32,
}

impl Turns {
    fn new(memory: u64) -> Self {
        let usual = pieces(memory_for(0, true));
        // More would only wait for processors.
        let all = pieces(memory / 8 * 5).clamp(usual, 8 * usual);
        let without_hurry = (all - usual).max(1);
        Self {
            all: Semaphore::new(all as usize),
            without_hurry: Semaphore::new(without_hurry as usize),
            pieces: all,
            pieces_without_hurry: without_hurry,
        }
    }

    async fn wait(&self, memory: u64, has_time: bool, longest: Duration) -> Option<Turn<'_>> {
        let wanted = pieces(memory);
        let turn = async {
            let slow = match has_time {
                true => {
                    let wanted = wanted.min(self.pieces_without_hurry);
                    Some(self.without_hurry.acquire_many(wanted).await.ok()?)
                }
                false => None,
            };
            let all = self.all.acquire_many(wanted.min(self.pieces)).await.ok()?;
            Some(Turn {
                _slow: slow,
                _all: all,
            })
        };
        tokio::time::timeout(longest, turn).await.ok()?
    }
}

struct Turn<'a> {
    _slow: Option<SemaphorePermit<'a>>,
    _all: SemaphorePermit<'a>,
}

fn pieces(memory: u64) -> u32 {
    u32::try_from(memory.div_ceil(PIECE)).unwrap_or(u32::MAX)
}

fn turns() -> &'static Turns {
    static TURNS: OnceLock<Turns> = OnceLock::new();
    TURNS.get_or_init(|| Turns::new(memory_here()))
}

/// Files whose process was stopped a short time ago, and how much time it had. The next question about the same file
/// would end the same way, and only keep others waiting.
#[derive(Default)]
struct Stopped(Mutex<VecDeque<(Asked, u64, Instant)>>);

/// The kind of question, and the hash of the file.
type Asked = (&'static str, [u8; 32]);

impl Stopped {
    const FOR: Duration = Duration::from_secs(10 * 60);
    const MOST: usize = 1000;

    fn list(&self) -> MutexGuard<'_, VecDeque<(Asked, u64, Instant)>> {
        let mut list = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        while list
            .front()
            .is_some_and(|(_, _, at)| at.elapsed() > Self::FOR)
        {
            list.pop_front();
        }
        list
    }

    fn is_empty(&self) -> bool {
        self.list().is_empty()
    }

    fn has(&self, asked: &Asked, seconds: u64) -> bool {
        let list = self.list();
        list.iter()
            .any(|(known, had, _)| known == asked && *had >= seconds)
    }

    fn add(&self, asked: Asked, seconds: u64) {
        let mut list = self.list();
        if list.len() >= Self::MOST {
            list.pop_front();
        }
        list.push_back((asked, seconds, Instant::now()));
    }
}

static STOPPED_BEFORE: LazyLock<Stopped> = LazyLock::new(Stopped::default);

async fn hash_of(files: &Arc<Vec<Vec<u8>>>) -> [u8; 32] {
    let files = Arc::clone(files);
    let hash = move || Sha256::digest(files.first().map(Vec::as_slice).unwrap_or_default()).into();
    tokio::task::spawn_blocking(hash).await.unwrap_or_default()
}

const STOPPED: &str =
    "the process that read it was stopped, because it took too much time or memory, or tried \
                       something that it may not do";

async fn in_process(
    order: Order,
    files: Vec<Vec<u8>>,
    has_time: bool,
) -> Result<(Done, Option<Vec<u8>>), NotAnswered> {
    let files = Arc::new(files);
    let stopped = || NotAnswered::Stopped(STOPPED.to_string());
    let kind = order.job.kind();
    if !STOPPED_BEFORE.is_empty() {
        let key = (kind, hash_of(&files).await);
        if STOPPED_BEFORE.has(&key, order.seconds) {
            return Err(stopped());
        }
    }
    let size = files.iter().map(Vec::len).sum();
    let memory = memory_for(size, order.pictures.is_some());
    let longest = match has_time {
        true => LONGEST_WAIT_WITHOUT_HURRY,
        false => LONGEST_WAIT,
    };
    let turn = turns().wait(memory, has_time, longest).await;
    let _turn = turn.ok_or(NotAnswered::Busy)?;
    let limit = Duration::from_secs(order.seconds + 5);
    let (why, is_of_file) = match tokio::time::timeout(limit, converse(&order, &files)).await {
        Ok(Ok(answer)) => return Ok(answer),
        Ok(Err(failure)) => failure,
        Err(_) => (
            format!("it took longer than {} seconds", order.seconds),
            true,
        ),
    };
    warn!(
        why,
        kind, "a process that looked into a file gave no answer"
    );
    // Not if it could not start or did not take the question: that is not what the file did, and somebody else can
    // send the same one.
    if is_of_file {
        STOPPED_BEFORE.add((kind, hash_of(&files).await), order.seconds);
    }
    Err(stopped())
}

/// Give the job to a new process, and take its answer. The process is stopped when this ends, however that is. The error
/// has a line for the log, and whether the process ended by itself or was stopped by the kernel.
async fn converse(
    order: &Order,
    files: &[Vec<u8>],
) -> Result<(Done, Option<Vec<u8>>), (String, bool)> {
    let here = |err: anyhow::Error| (format!("{err:#}"), false);
    let question = serde_json::to_vec(order).map_err(|err| here(err.into()))?;
    if question.len() > LARGEST_QUESTION {
        return Err(("the question is too long".to_string(), false));
    }
    let program = own_program().map_err(|err| here(err.into()))?;
    let mut command = tokio::process::Command::new(program);
    command
        .arg("--check-worker")
        .env_clear()
        .env("RTEN_NUM_THREADS", order.threads.to_string())
        // Each would set aside a lot of memory, and count the processors after that is not possible any more.
        .env("MALLOC_ARENA_MAX", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let started = command.spawn().context("it could not be started");
    let mut process = started.map_err(here)?;
    let pipes = (
        process.stdin.take(),
        process.stdout.take(),
        process.stderr.take(),
    );
    let (Some(mut input), Some(mut output), Some(mut errors)) = pipes else {
        return Err(("it has no pipes".to_string(), false));
    };

    let give = async move {
        input
            .write_all(&(question.len() as u32).to_be_bytes())
            .await?;
        input.write_all(&question).await?;
        input.write_all(&[files.len() as u8]).await?;
        for file in files {
            input.write_all(&(file.len() as u32).to_be_bytes()).await?;
            input.write_all(file).await?;
        }
        input.shutdown().await
    };
    let take = async {
        let (longest, largest) = order.job.largest_answer();
        let done = take_piece(&mut output, longest).await?;
        // The error would quote what the process wrote.
        let done = serde_json::from_slice::<Done>(&done).ok();
        let done = done.context("the answer cannot be read")?;
        let copy = match output.read_u8().await? {
            0 => None,
            1 => Some(take_piece(&mut output, largest).await?),
            other => bail!("{other} is no answer"),
        };
        ensure!(
            output.read(&mut [0]).await? == 0,
            "it said more than it should"
        );
        anyhow::Ok((done, copy))
    };
    let mut said = Vec::new();
    let listen = async {
        let mut start = (&mut errors).take(MOST_SAID);
        let _ = start.read_to_end(&mut said).await;
        // It must not wait for somebody to read the rest.
        let _ = tokio::io::copy(&mut errors, &mut tokio::io::sink()).await;
    };
    let (given, taken, ()) = tokio::join!(give, take, listen);
    let status = process.wait().await.map_err(|err| here(err.into()))?;
    if !status.success() {
        // It can write anything, also what looks like another line of the log.
        let said = for_the_log(order.job.kind(), &String::from_utf8_lossy(&said));
        return Err((format!("{status}: {said:?}"), true));
    }
    given.map_err(|err| (format!("it did not take the file: {err}"), true))?;
    taken.map_err(|err| (format!("{err:#}"), true))
}

/// The start of what a process says. The one that knows passwords could write them there.
fn for_the_log(kind: &str, said: &str) -> String {
    match kind {
        "unlock" => "(not shown)".to_string(),
        _ => said.trim().chars().take(MOST_LOGGED).collect(),
    }
}

async fn take_piece(from: &mut (impl AsyncRead + Unpin), most: usize) -> anyhow::Result<Vec<u8>> {
    let length = from.read_u32().await? as usize;
    ensure!(length <= most, "an answer of {length} bytes is too long");
    // Not all at once: that many bytes were only announced.
    let mut piece = Vec::new();
    from.take(length as u64).read_to_end(&mut piece).await?;
    ensure!(piece.len() == length, "the answer is cut off");
    Ok(piece)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SOON: Duration = Duration::from_millis(50);

    #[tokio::test]
    async fn long_jobs_leave_room_for_others() {
        for memory in [1_u64 << 30, 4 << 30, 16 << 30, 1 << 40] {
            let turns = Turns::new(memory);
            let each = memory_for(0, true);
            let mut slow = Vec::new();
            while let Some(turn) = turns.wait(each, true, SOON).await {
                slow.push(turn);
                assert!(slow.len() < 100);
            }
            if memory >= 4 << 30 {
                assert!(!slow.is_empty());
                assert!(turns.wait(each, false, SOON).await.is_some(), "{memory}");
            }
            drop(slow);
            // The largest file has to wait for all others, and not for ever.
            assert!(turns
                .wait(memory_for(2 << 30, true), false, SOON)
                .await
                .is_some());
            assert!(turns
                .wait(memory_for(2 << 30, true), true, SOON)
                .await
                .is_some());
        }
    }

    #[test]
    fn a_file_that_was_stopped_is_not_tried_again_right_away() {
        let stopped = Stopped::default();
        assert!(stopped.is_empty());
        stopped.add(("content", [1; 32]), 120);
        let has = |kind, file, seconds| stopped.has(&(kind, [file; 32]), seconds);
        assert!(has("content", 1, 120) && has("content", 1, 60));
        // With more time it can work, and other files have nothing to do with it.
        assert!(!has("content", 1, 1200) && !has("content", 2, 60));
        // Whoever makes one question fail does not have the file refused everywhere.
        assert!(!has("dlp", 1, 60));
    }
}
