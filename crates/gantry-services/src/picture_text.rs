//! Reads the text in pictures and scanned pages, so that a marking or a card number in a scan is
//! checked like any other.
//!
//! QR codes are always read. Words are not until [`enable`] is given the folder that holds the two
//! models. They are for English letters, and make mistakes: a clean result means that nothing was seen, not that nothing is
//! there. What could not be read at all is reported in [`PictureText::unread`].

use std::borrow::Cow;
use std::cell::Cell;
use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, LazyLock, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};
use image::codecs::{gif::GifDecoder, png::PngDecoder, webp::WebPDecoder};
use image::{AnimationDecoder, DynamicImage, GrayImage, ImageReader, ImageResult, Limits, Luma};
use lopdf::{Dictionary, Document, Object, ObjectId};
use ocrs::{ImageSource, OcrEngine, OcrEngineParams};
use regex::Regex;
use sha2::{Digest, Sha256};

use crate::cdr::tiff::Pages;
use crate::cdr::{detect_picture_format, PictureFormat};
use crate::misread_markings::corrected_lines;
use crate::pdf_scans::{self, Scan};
use crate::pdf_strips::strips;
use crate::qr_codes::{self, QrCodes};

pub const DETECTION_MODEL: &str = "text-detection.onnx";
pub const RECOGNITION_MODEL: &str = "text-recognition.onnx";

/// Longest side of a picture when it is read. An A4 page at 300 dots per inch is 3508 high.
const MAX_SIDE: u32 = 3508;
/// Smaller than this, letters are enlarged first, because the models miss them otherwise.
const MIN_SIDE: u32 = 1400;
const MAX_PIXELS: u64 = 120_000_000;
const MAX_DECODE_BYTES: u64 = 512 * 1024 * 1024;
/// Too small to hold a word that anyone could read.
pub(crate) const MIN_WIDTH: u32 = 24;
pub(crate) const MIN_HEIGHT: u32 = 8;
/// Results kept, because the marking and DLP checks each read the same file.
const KEEP_RESULTS: usize = 4096;

/// The words found in one or more pictures.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PictureText {
    pub text: String,
    /// Why some of it could not be read.
    pub unread: Option<String>,
    /// What the QR codes say. It is in `text` as well.
    pub codes: Vec<String>,
    /// How many look like QR codes and could not be read.
    pub unreadable_codes: usize,
}

impl PictureText {
    fn unread(reason: impl Into<String>) -> Self {
        Self {
            unread: Some(reason.into()),
            ..Self::default()
        }
    }

    fn add_codes(&mut self, codes: QrCodes) {
        for text in &codes.texts {
            self.text.push_str(text);
            self.text.push('\n');
        }
        self.codes.extend(codes.texts);
        self.unreadable_codes += codes.unreadable;
    }

    fn add(&mut self, other: Self) {
        self.text.push_str(&other.text);
        self.text.push('\n');
        // That is the reason which matters even where words are not read.
        if self.unread.is_none() || other.unread.as_deref() == Some(OUT_OF_TIME) {
            self.unread = other.unread;
        }
        self.codes.extend(other.codes);
        self.unreadable_codes += other.unreadable_codes;
    }
}

/// Limits how many pictures are read at once, since a large one takes hundreds of megabytes to open.
/// Every page takes a turn of its own, and who waits longest is next. So a long scan does not hold up
/// the letter behind it.
struct Turns {
    line: Mutex<Line>,
    moved: Condvar,
}

struct Line {
    free: usize,
    waiting: VecDeque<u64>,
    last_number: u64,
}

struct Turn<'a>(&'a Turns);

impl Turns {
    fn new(at_once: usize) -> Self {
        Self {
            line: Mutex::new(Line {
                free: at_once,
                waiting: VecDeque::new(),
                last_number: 0,
            }),
            moved: Condvar::new(),
        }
    }

    fn line(&self) -> MutexGuard<'_, Line> {
        self.line.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Wait for a turn until the current file runs out of time.
    fn wait(&self) -> Option<Turn<'_>> {
        self.is_reached().then(|| Turn(self))
    }

    fn is_reached(&self) -> bool {
        let mut line = self.line();
        line.last_number += 1;
        let number = line.last_number;
        line.waiting.push_back(number);
        loop {
            let is_next = line.waiting.front() == Some(&number);
            let left = DEADLINE.get().map_or(Duration::MAX, |at| {
                at.saturating_duration_since(Instant::now())
            });
            let has_turn = is_next && line.free > 0 && !left.is_zero();
            if has_turn || left.is_zero() {
                line.waiting.retain(|waiting| *waiting != number);
                line.free -= usize::from(has_turn);
                self.moved.notify_all();
                return has_turn;
            }
            let waited = self.moved.wait_timeout(line, left);
            line = waited.unwrap_or_else(|e| e.into_inner()).0;
        }
    }
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        self.0.line().free += 1;
        self.0.moved.notify_all();
    }
}

struct Reader {
    /// `None` when only the opening of pictures is being tested.
    engine: Option<OcrEngine>,
    turns: Turns,
    at_once: usize,
    time_per_file: Duration,
    recent: Mutex<Recent>,
}

#[derive(Default)]
struct Recent {
    results: HashMap<[u8; 32], Arc<PictureText>>,
    order: VecDeque<[u8; 32]>,
}

static READER: OnceLock<Reader> = OnceLock::new();

/// The one to use while reading words is off.
static CODE_READER: LazyLock<Reader> =
    LazyLock::new(|| Reader::new(None, Duration::from_secs(60), 4));

fn reader() -> &'static Reader {
    READER.get().unwrap_or_else(|| &CODE_READER)
}

/// Load the models in `folder` and read pictures from now on, for at most `time_per_file` each file.
pub fn enable(folder: &Path, time_per_file: Duration) -> Result<()> {
    let load = |name: &str| {
        let path = folder.join(name);
        rten::Model::load_file(&path)
            .map_err(|e| anyhow!("{e}"))
            .with_context(|| format!("could not load {}", path.display()))
    };
    let engine = OcrEngine::new(OcrEngineParams {
        detection_model: Some(load(DETECTION_MODEL)?),
        recognition_model: Some(load(RECOGNITION_MODEL)?),
        ..OcrEngineParams::default()
    })
    .map_err(|e| anyhow!("could not start text recognition: {e}"))?;
    start(Some(engine), time_per_file);
    let _ = SOURCE.set((folder.to_path_buf(), time_per_file));
    Ok(())
}

/// Where the models are, and the time for each file.
static SOURCE: OnceLock<(PathBuf, Duration)> = OnceLock::new();

/// What another process has to know to read pictures as this one does: the folder with the models, and how long the
/// pictures of a file may take for whoever asks now. `None` if words are not read.
pub fn for_another_process() -> Option<(PathBuf, Duration)> {
    let (folder, time) = SOURCE.get()?;
    let time = match has_time() {
        true => time.saturating_mul(WITHOUT_HURRY),
        false => *time,
    };
    Some((folder.clone(), time))
}

/// Whether nobody waits for this with an open connection.
pub fn has_time() -> bool {
    HAS_TIME.try_with(|()| ()).is_ok() || HAS_TIME_HERE.get()
}

/// Start the threads that read words, for a process that may not start any later. `RTEN_NUM_THREADS` says how many.
pub fn start_threads() {
    // They give themselves names when they start, so wait until each of them has done something.
    rten::thread_pool().run(|| rayon::broadcast(|_| ()));
}

/// Open pictures without reading them, which is all that fuzzing needs.
#[doc(hidden)]
pub fn enable_without_models(time_per_file: Duration) {
    start(None, time_per_file);
}

fn start(engine: Option<OcrEngine>, time_per_file: Duration) {
    let cores = std::thread::available_parallelism().map_or(1, usize::from);
    // Reading one page keeps most processors busy, so more pages at a time are hardly faster, and make
    // others wait longer for their turn.
    let at_once = (cores / 4).clamp(1, 4);
    let _ = READER.set(Reader::new(engine, time_per_file, at_once));
}

/// Whether words are read. If not, nobody expects to hear that a picture could not be.
pub(crate) fn is_enabled() -> bool {
    READER.get().is_some()
}

thread_local! {
    static DEADLINE: Cell<Option<Instant>> = const { Cell::new(None) };
}

/// How much longer the pictures of a file may take if nobody waits for it with an open connection.
const WITHOUT_HURRY: u32 = 40;

tokio::task_local! {
    static HAS_TIME: ();
}

thread_local! {
    static HAS_TIME_HERE: Cell<bool> = const { Cell::new(false) };
}

/// Do `work`, in which nobody waits for a file with an open connection. Pictures that are read by it
/// and by [`on_own_thread`] within it get much more time.
pub async fn without_hurry<F: Future>(work: F) -> F::Output {
    HAS_TIME.scope((), work).await
}

/// Do `work` where it does not hold up other requests, with as much time for pictures as this task has.
pub fn on_own_thread<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> tokio::task::JoinHandle<T> {
    struct Restore;
    impl Drop for Restore {
        fn drop(&mut self) {
            HAS_TIME_HERE.set(false);
        }
    }
    let has_time = HAS_TIME.try_with(|()| ()).is_ok();
    tokio::task::spawn_blocking(move || {
        let _restore = Restore;
        HAS_TIME_HERE.set(has_time);
        work()
    })
}

/// Shares one time limit between all the pictures in a file, for as long as it is held.
pub struct FileTimer {
    is_outermost: bool,
}

impl FileTimer {
    #[must_use]
    pub fn start() -> Self {
        Self::at_most(Duration::MAX)
    }

    /// For a caller that has somebody waiting, who will give up after a while.
    #[must_use]
    pub fn at_most(limit: Duration) -> Self {
        let is_outermost = DEADLINE.get().is_none();
        if is_outermost {
            let mut time = reader().time_per_file;
            if HAS_TIME_HERE.get() {
                time = time.saturating_mul(WITHOUT_HURRY);
            }
            DEADLINE.set(Some(Instant::now() + time.min(limit)));
        }
        Self { is_outermost }
    }
}

impl Drop for FileTimer {
    fn drop(&mut self) {
        if self.is_outermost {
            DEADLINE.set(None);
        }
    }
}

fn out_of_time() -> bool {
    DEADLINE.get().is_some_and(|at| Instant::now() >= at)
}

thread_local! {
    static PASS_OVER: Cell<bool> = const { Cell::new(false) };
}

/// Run `inspect` without reading the words in any picture, for a file whose pictures have been read
/// already.
pub fn passing_over_pictures<T>(inspect: impl FnOnce() -> T) -> T {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            PASS_OVER.set(self.0);
        }
    }
    let _restore = Restore(PASS_OVER.replace(true));
    inspect()
}

const OUT_OF_TIME: &str = "it has more pictures than could be read in the time allowed";

/// Whether `bytes` is a kind of picture that can be read, whatever its name says.
pub fn is_picture(bytes: &[u8], name: &str) -> bool {
    picture_format(bytes, name).is_some()
}

pub(crate) fn picture_format(bytes: &[u8], name: &str) -> Option<PictureFormat> {
    // Every other kind starts with something that gives it away.
    let is_tga = bytes.ends_with(b"TRUEVISION-XFILE.\0")
        || std::path::Path::new(name)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("tga"));
    let file_type = if is_tga { "image/tga" } else { "" };
    detect_picture_format(bytes, file_type).map(|(format, _)| format)
}

/// Read a picture file. Returns `None` if `bytes` is not a kind of picture that can be read.
pub fn read_picture(bytes: &[u8], name: &str) -> Option<PictureText> {
    let format = picture_format(bytes, name)?;
    if PASS_OVER.get() {
        return Some(PictureText::default());
    }
    let mut found = read_format(bytes, format);
    if !is_enabled() {
        found.unread = None;
    }
    Some(found)
}

fn read_format(bytes: &[u8], format: PictureFormat) -> PictureText {
    let reader = reader();
    let _timer = FileTimer::start();
    let cursor = Cursor::new(bytes);
    match format {
        PictureFormat::Tiff => reader.read_tiff(bytes),
        PictureFormat::Gif => reader.read_animation(bytes, format, GifDecoder::new(cursor)),
        PictureFormat::Png => match PngDecoder::with_limits(cursor, decode_limits()) {
            Ok(png) if png.is_apng().unwrap_or(false) => {
                reader.read_animation(bytes, format, png.apng())
            }
            _ => reader.read_still(bytes, format),
        },
        PictureFormat::WebP => match WebPDecoder::new(cursor) {
            Ok(webp) if webp.has_animation() => reader.read_animation(bytes, format, Ok(webp)),
            _ => reader.read_still(bytes, format),
        },
        _ => reader.read_still(bytes, format),
    }
}

/// Read every picture in a PDF, which is all there is in a scanned one. `inline` holds those drawn
/// from within a page. Returns `None` if there are none.
pub fn read_pdf_pictures(doc: &Document, inline: &InlinePictures) -> Option<PictureText> {
    if PASS_OVER.get() {
        return None;
    }
    let mut found = read_all_in_pdf(doc, inline)?;
    if !is_enabled() {
        // There can be codes on the pages that nobody got to.
        found.unread = found.unread.filter(|reason| reason == OUT_OF_TIME);
    }
    Some(found)
}

fn read_all_in_pdf(doc: &Document, inline: &InlinePictures) -> Option<PictureText> {
    let reader = reader();
    let _timer = FileTimer::start();
    let mut all: Option<PictureText> = inline.unread.then(|| {
        PictureText::unread("a picture drawn within a page of the PDF could not be opened")
    });
    for drawn in &inline.drawn {
        if out_of_time() {
            break;
        }
        let codes = qr_codes::in_picture(drawn);
        if !codes.is_empty() {
            all.get_or_insert_with(PictureText::default)
                .add_codes(codes);
        }
    }
    // Most PDFs have none, and need not wait for the ones that do.
    if inline.pictures.is_empty() && stored_pictures(doc).next().is_none() {
        return all;
    }
    // Strips that are one page together are read as that, and then not again each by itself.
    let strips: Vec<_> = strips(doc).into_iter().collect();
    let pages = reader.side_by_side(&strips, |strips| {
        joined_strips(doc, strips).map(|page| reader.read(&page))
    });
    let mut joined = HashSet::new();
    for (strips, page) in strips.iter().zip(pages) {
        // What is left is reported below.
        if let Some(Some(page)) = page {
            all.get_or_insert_with(PictureText::default).add(page);
            joined.extend(strips.iter().copied());
        }
    }
    let stored = stored_pictures(doc).filter(|(id, _)| !joined.contains(id));
    let pictures = stored.map(|(_, stream)| stream).chain(&inline.pictures);
    let pictures: Vec<_> = pictures.collect();
    let found = reader.side_by_side(&pictures, |stream| match pdf_picture(doc, stream, false) {
        Ok(Some((picture, unread))) => {
            let mut found = reader.read(&picture);
            found.unread = found.unread.or(unread);
            found
        }
        Ok(None) => PictureText::default(),
        Err(reason) => PictureText::unread(reason),
    });
    let found = found.into_iter();
    let found = found.map(|found| found.unwrap_or_else(|| PictureText::unread(OUT_OF_TIME)));
    for found in found {
        all.get_or_insert_with(PictureText::default).add(found);
    }
    all
}

/// How many pages of a document are looked at side by side.
static PAGES_AT_ONCE: AtomicUsize = AtomicUsize::new(1);

/// Look at several pages at once from now on. Not for sandboxed workers, which may not start threads.
pub fn use_threads() {
    let cores = std::thread::available_parallelism().map_or(1, usize::from);
    PAGES_AT_ONCE.store(cores, Ordering::Relaxed);
}

pub(crate) fn decode_limits() -> Limits {
    let mut limits = Limits::default();
    limits.max_alloc = Some(MAX_DECODE_BYTES);
    limits
}

impl Reader {
    /// What `look` finds in each of the items, in their order. They share the time limit of the file,
    /// and those that it does not reach have nothing.
    fn side_by_side<T: Sync, F: Send>(
        &self,
        items: &[T],
        look: impl Fn(&T) -> F + Sync,
    ) -> Vec<Option<F>> {
        let look = |item: &T| {
            let _turn = self.turns.wait()?;
            Some(look(item))
        };
        let at_once = PAGES_AT_ONCE.load(Ordering::Relaxed).min(self.at_once);
        if at_once <= 1 || items.len() <= 1 {
            return items.iter().map(look).collect();
        }
        let next = AtomicUsize::new(0);
        let all = Mutex::new(Vec::with_capacity(items.len()));
        let deadline = DEADLINE.get();
        std::thread::scope(|scope| {
            for _ in 0..at_once.min(items.len()) {
                scope.spawn(|| {
                    DEADLINE.set(deadline);
                    loop {
                        let number = next.fetch_add(1, Ordering::Relaxed);
                        let Some(item) = items.get(number) else {
                            return;
                        };
                        let found = look(item);
                        let mut all = all.lock().unwrap_or_else(|e| e.into_inner());
                        all.push((number, found));
                    }
                });
            }
        });
        let mut all = all.into_inner().unwrap_or_else(|e| e.into_inner());
        all.sort_by_key(|(number, _)| *number);
        all.into_iter().map(|(_, found)| found).collect()
    }

    /// A sandboxed worker may not open files, so nothing here may ask how many processors there are.
    fn new(engine: Option<OcrEngine>, time_per_file: Duration, at_once: usize) -> Self {
        Self {
            engine,
            turns: Turns::new(at_once),
            at_once,
            time_per_file,
            recent: Mutex::default(),
        }
    }

    fn read_still(&self, bytes: &[u8], format: PictureFormat) -> PictureText {
        let Some(_turn) = self.turns.wait() else {
            return PictureText::unread(OUT_OF_TIME);
        };
        match decode(bytes, format) {
            Ok(picture) => self.read(&picture),
            Err(reason) => PictureText::unread(reason),
        }
    }

    /// Read every frame. The one shown when animation is off need not be among them.
    fn read_animation<'a>(
        &self,
        bytes: &[u8],
        format: PictureFormat,
        decoder: ImageResult<impl AnimationDecoder<'a> + 'a>,
    ) -> PictureText {
        let mut all = self.read_still(bytes, format);
        // That also checks its size, which the decoders below do not.
        if all.unread.is_some() {
            return all;
        }
        let frames = match decoder {
            Ok(decoder) => decoder.into_frames(),
            Err(e) => {
                all.add(PictureText::unread(format!(
                    "an animated picture could not be opened: {e}"
                )));
                return all;
            }
        };
        for frame in frames {
            let Some(_turn) = self.turns.wait() else {
                all.add(PictureText::unread(OUT_OF_TIME));
                break;
            };
            match frame {
                Ok(frame) => all.add(self.read(&to_grey(frame.into_buffer().into()))),
                Err(e) => {
                    all.add(PictureText::unread(format!(
                        "an animated picture could not be read to the end: {e}"
                    )));
                    break;
                }
            }
        }
        all
    }

    fn read_tiff(&self, bytes: &[u8]) -> PictureText {
        let pages = match Pages::open(bytes) {
            Ok(pages) => pages,
            Err(reason) => {
                return PictureText::unread(format!("a picture could not be opened: {reason}"))
            }
        };
        let mut all = PictureText::default();
        let found = self.side_by_side(&pages.all(), |page| match page.in_grey() {
            Ok(picture) => self.read(&picture),
            Err(reason) => PictureText::unread(format!("a page could not be read: {reason}")),
        });
        for page in found {
            all.add(page.unwrap_or_else(|| PictureText::unread(OUT_OF_TIME)));
        }
        all
    }

    /// Read a picture, or repeat the result if the same pixels were read recently.
    fn read(&self, picture: &GrayImage) -> PictureText {
        let mut key = Sha256::new();
        key.update(picture.width().to_le_bytes());
        key.update(picture.as_raw());
        let key: [u8; 32] = key.finalize().into();
        let recent = || self.recent.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(found) = recent().results.get(&key).cloned() {
            return (*found).clone();
        }
        let codes = qr_codes::in_picture(picture);
        let mut found = self.read_any_way_up(picture);
        found.add_codes(codes);
        // One that ran out of time may be read in full when it is not behind others.
        if found.unread.as_deref() != Some(OUT_OF_TIME) {
            let mut recent = recent();
            if recent
                .results
                .insert(key, Arc::new(found.clone()))
                .is_none()
            {
                recent.order.push_back(key);
            }
            if recent.order.len() > KEEP_RESULTS {
                if let Some(oldest) = recent.order.pop_front() {
                    recent.results.remove(&oldest);
                }
            }
        }
        found
    }

    /// Read a picture, turning it if it does not make sense the way up it is.
    fn read_any_way_up(&self, picture: &GrayImage) -> PictureText {
        let (width, height) = picture.dimensions();
        let is_too_small = width.max(height) < MIN_WIDTH || width.min(height) < MIN_HEIGHT;
        if is_too_small || self.engine.is_none() {
            return PictureText::default();
        }
        let picture = resized(picture);
        let mut all = PictureText::default();
        for quarter_turns in [0, 1, 3, 2] {
            if out_of_time() {
                all.unread = Some(OUT_OF_TIME.to_string());
                break;
            }
            let turned = match quarter_turns {
                0 => None,
                1 => Some(image::imageops::rotate90(&*picture)),
                2 => Some(image::imageops::rotate180(&*picture)),
                _ => Some(image::imageops::rotate270(&*picture)),
            };
            match self.read_upright(turned.as_ref().unwrap_or(&picture)) {
                // There is nothing that looks like writing, whichever way up it is.
                Ok(None) => break,
                Ok(Some(text)) => {
                    let is_english = reads_as_english(&text);
                    all.text.push_str(&with_likely_markings(text));
                    all.text.push('\n');
                    if is_english {
                        break;
                    }
                }
                Err(reason) => {
                    all.unread = Some(reason);
                    break;
                }
            }
        }
        all
    }

    fn read_upright(&self, picture: &GrayImage) -> Result<Option<String>, String> {
        let Some(engine) = &self.engine else {
            return Ok(None);
        };
        let failed = |e: &dyn std::fmt::Display| format!("text recognition failed: {e}");
        let source = ImageSource::from_bytes(picture.as_raw(), picture.dimensions())
            .map_err(|e| failed(&e))?;
        let input = engine.prepare_input(source).map_err(|e| failed(&e))?;
        let words = engine.detect_words(&input).map_err(|e| failed(&e))?;
        if words.is_empty() {
            return Ok(None);
        }
        let lines = engine.find_text_lines(&input, &words);
        let lines = engine
            .recognize_text(&input, &lines)
            .map_err(|e| failed(&e))?;
        let text: Vec<String> = lines
            .into_iter()
            .flatten()
            .map(|line| line.to_string())
            .collect();
        Ok(Some(text.join("\n")))
    }
}

fn resized(picture: &GrayImage) -> std::borrow::Cow<'_, GrayImage> {
    let (width, height) = picture.dimensions();
    let longest = width.max(height);
    let target = longest.clamp(MIN_SIDE, MAX_SIDE).min(longest * 3);
    if target == longest {
        return std::borrow::Cow::Borrowed(picture);
    }
    let scaled = |side: u32| {
        let side = u64::from(side) * u64::from(target) / u64::from(longest);
        u32::try_from(side).unwrap_or(MAX_SIDE).max(1)
    };
    std::borrow::Cow::Owned(image::imageops::resize(
        picture,
        scaled(width),
        scaled(height),
        image::imageops::FilterType::Triangle,
    ))
}

/// Text read sideways or upside down is a jumble in which common words do not turn up. Words of two
/// letters do, by chance.
fn reads_as_english(text: &str) -> bool {
    const COMMON: &[&str] = &[
        "the", "and", "for", "that", "this", "with", "you", "are", "from", "was", "not", "will",
        "have", "has", "which", "but", "all", "any", "can", "our", "your", "been", "their", "may",
        "must", "page",
    ];
    let mut seen: Vec<&str> = Vec::new();
    for word in text.split(|c: char| !c.is_ascii_alphabetic()) {
        if let Some(common) = COMMON.iter().find(|c| c.eq_ignore_ascii_case(word)) {
            if !seen.contains(common) {
                seen.push(common);
            }
        }
    }
    seen.len() >= 3
}

/// The models often drop spaces and misread punctuation, which separate the parts of a marking, and
/// take a letter for one that looks like it. This adds each marking on a line of its own, as it was
/// probably written.
fn with_likely_markings(mut text: String) -> String {
    text.push_str(&corrected_lines(&text));
    static MARKINGS: OnceLock<[(Regex, &str); 5]> = OnceLock::new();
    let markings = MARKINGS.get_or_init(|| {
        [
            (r"\bTLP[\s.:;,]{0,3}(AMBER)\W{0,2}STRICT\b", "TLP:AMBER+STRICT"),
            (r"\bTLP[\s.:;,]{0,3}(RED|AMBER|GREEN|CLEAR)\b", "TLP:$1"),
            (r"\bTOP\W{0,2}SECRET", "TOP SECRET"),
            (
                r"\bOFFICIAL\W{0,3}(?:SENSITIVE|Sensitive)",
                "OFFICIAL: Sensitive",
            ),
            // The slashes in `SECRET//REL TO` are often read as a letter.
            (
                r"(SECRET|PROTECTED|OFFICIAL|SENSITIVE|Sensitive)[I|l/\\]{1,3}\s?(REL|CABINET|NATIONAL|AUSTEO|AGAO|LEGAL|PERSONAL)",
                "$1 $2 TO",
            ),
        ]
        .map(|(pattern, written)| (Regex::new(pattern).expect("marking regex"), written))
    });
    let mut likely = String::new();
    for (pattern, written) in markings {
        for found in pattern.captures_iter(&text) {
            likely.push('\n');
            found.expand(written, &mut likely);
        }
    }
    text.push_str(&likely);
    text
}

/// Decode a picture to shades of grey, with anything see-through placed on a contrasting colour.
fn decode(bytes: &[u8], format: PictureFormat) -> Result<GrayImage, String> {
    let mut reader = ImageReader::with_format(Cursor::new(bytes), format.image_crate_format());
    reader.limits(decode_limits());
    let picture = reader
        .decode()
        .map_err(|e| format!("a picture could not be opened: {e}"))?;
    if u64::from(picture.width()) * u64::from(picture.height()) > MAX_PIXELS {
        return Err("a picture is too large to read".to_string());
    }
    Ok(to_grey(picture))
}

pub(crate) fn to_grey(picture: DynamicImage) -> GrayImage {
    if !picture.color().has_alpha() {
        return picture.into_luma8();
    }
    let picture = picture.into_luma_alpha8();
    let (mut total, mut weight) = (0u64, 0u64);
    for pixel in picture.pixels() {
        total += u64::from(pixel.0[0]) * u64::from(pixel.0[1]);
        weight += u64::from(pixel.0[1]);
    }
    let is_mostly_light = weight > 0 && total / weight > 170;
    let behind = if is_mostly_light { 0u32 } else { 255 };
    GrayImage::from_fn(picture.width(), picture.height(), |x, y| {
        let [shade, alpha] = picture.get_pixel(x, y).0.map(u32::from);
        Luma([((shade * alpha + behind * (255 - alpha)) / 255) as u8])
    })
}

/// Pictures that a PDF draws from within a page, rather than keeping as objects of their own.
#[derive(Debug, Default)]
pub struct InlinePictures {
    pub pictures: Vec<lopdf::Stream>,
    /// Many small rectangles, which can form a QR code.
    pub(crate) drawn: Vec<GrayImage>,
    /// Whether there was one that could not be separated from the page.
    pub unread: bool,
}

/// Look up a setting of a picture, which has a short name when it is drawn from within a page.
fn setting<'a>(
    doc: &'a Document,
    dict: &'a Dictionary,
    name: &[u8],
    short: &[u8],
) -> Option<&'a Object> {
    [name, short]
        .into_iter()
        .find_map(|key| dict.get_deref(key, doc).ok())
}

pub(crate) fn stored_pictures(doc: &Document) -> impl Iterator<Item = (ObjectId, &lopdf::Stream)> {
    doc.objects.iter().filter_map(|(id, object)| {
        let stream = object.as_stream().ok()?;
        let kind = stream.dict.get_deref(b"Subtype", doc);
        let is_picture = kind.and_then(Object::as_name).is_ok_and(|k| k == b"Image");
        is_picture.then_some((*id, stream))
    })
}

/// The page that `strips` are cut from, or `None` if they do not go together or one of them cannot
/// be opened in full.
pub(crate) fn joined_strips(doc: &Document, strips: &[ObjectId]) -> Option<GrayImage> {
    let mut width = 0;
    let mut rows = Vec::new();
    for id in strips {
        if out_of_time() {
            return None;
        }
        let stream = doc.get_object(*id).and_then(Object::as_stream).ok()?;
        let (strip, unread) = pdf_picture(doc, stream, true).ok()??;
        if width == 0 {
            width = strip.width();
        }
        let is_too_large = rows.len() as u64 + strip.as_raw().len() as u64 > MAX_PIXELS;
        if strip.width() != width || unread.is_some() || is_too_large {
            return None;
        }
        rows.extend_from_slice(strip.as_raw());
    }
    let height = u32::try_from(rows.len() / width.max(1) as usize).ok()?;
    GrayImage::from_raw(width, height, rows)
}

/// A picture of a PDF without the filters that only pack it.
pub(crate) struct PackedPicture<'a> {
    pub(crate) height: u32,
    /// The format of the picture, unless it is stored as plain pixels.
    pub(crate) codec: Option<Vec<u8>>,
    pub(crate) params: Option<Object>,
    pub(crate) data: Cow<'a, [u8]>,
}

fn size_of(doc: &Document, dict: &Dictionary) -> Result<(u32, u32), String> {
    let side = |name, short| {
        setting(doc, dict, name, short)
            .and_then(|n| u32::try_from(n.as_i64().ok()?).ok())
            .ok_or("a picture in the PDF does not give its size")
    };
    Ok((side(b"Width", b"W")?, side(b"Height", b"H")?))
}

pub(crate) fn packed_picture<'a>(
    doc: &Document,
    stream: &'a lopdf::Stream,
) -> Result<PackedPicture<'a>, String> {
    let dict = &stream.dict;
    let (width, height) = size_of(doc, dict)?;
    let pixels = u64::from(width) * u64::from(height);
    if pixels > MAX_PIXELS {
        return Err("a picture in the PDF is too large to read".to_string());
    }

    let list = |value: Option<&Object>| -> Vec<Object> {
        let resolved = |value: &Object| match value {
            Object::Reference(id) => doc.get_object(*id).cloned().unwrap_or(Object::Null),
            other => other.clone(),
        };
        match value {
            Some(Object::Array(items)) => items.iter().map(resolved).collect(),
            Some(one) => vec![one.clone()],
            None => Vec::new(),
        }
    };
    let mut filters = list(setting(doc, dict, b"Filter", b"F"));
    let mut params = list(setting(doc, dict, b"DecodeParms", b"DP"));
    params.resize(filters.len(), Object::Null);
    let is_picture_format = |filter: &Object| {
        matches!(
            filter.as_name(),
            Ok(b"DCTDecode" | b"DCT" | b"CCITTFaxDecode" | b"CCF" | b"JBIG2Decode" | b"JPXDecode")
        )
    };
    let codec = filters
        .pop_if(|filter| is_picture_format(filter))
        .and_then(|filter| filter.as_name().ok().map(<[u8]>::to_vec));
    let codec_params = codec.as_ref().and_then(|_| params.pop());

    let data = if filters.is_empty() {
        Cow::Borrowed(stream.content.as_slice())
    } else {
        // Room for four colours of two bytes each. Anything longer is not this picture.
        let longest = usize::try_from(pixels.saturating_mul(8).max(1 << 20)).unwrap_or(usize::MAX);
        let mut packed = Dictionary::new();
        packed.set("Filter", Object::Array(filters));
        packed.set("DecodeParms", Object::Array(params));
        Cow::Owned(
            lopdf::Stream::new(packed, stream.content.clone())
                .decompressed_content_with_limit(longest)
                .map_err(|e| format!("a picture in the PDF could not be unpacked: {e}"))?,
        )
    };

    Ok(PackedPicture {
        height,
        codec,
        params: codec_params,
        data,
    })
}

/// Decode a picture in a PDF. Also returns why, if part of it is missing. Returns `None` if it is too
/// small to hold any writing, unless it is a strip of something larger.
pub(crate) fn pdf_picture(
    doc: &Document,
    stream: &lopdf::Stream,
    is_strip: bool,
) -> Result<Option<(GrayImage, Option<String>)>, String> {
    let (width, height) = size_of(doc, &stream.dict)?;
    if !is_strip && (width.max(height) < MIN_WIDTH || width.min(height) < MIN_HEIGHT) {
        return Ok(None);
    }
    let picture = packed_picture(doc, stream)?;
    Ok(Some(match picture.codec.as_deref() {
        None => {
            let picture = raw_pdf_picture(doc, &stream.dict, &picture.data, width, height)?;
            (picture, None)
        }
        Some(b"DCTDecode" | b"DCT") => (decode(&picture.data, PictureFormat::Jpeg)?, None),
        Some(_) => match pdf_scans::open(doc, &stream.dict, &picture, DEADLINE.get()) {
            Some(Ok(Scan::Page(page))) => {
                let cut = page.is_cut_short;
                let unread = cut.then(|| "a scanned page in the PDF is cut short".to_string());
                (page.to_grey(), unread)
            }
            Some(Ok(Scan::Colour(picture, cut))) => {
                let unread = cut.then(|| "a scan in the PDF is damaged".to_string());
                (to_grey(picture), unread)
            }
            Some(Err(reason)) => return Err(reason),
            None => return Err("a picture in the PDF has an unknown format".to_string()),
        },
    }))
}

/// Pictures that are stored as plain pixels, in the colour spaces that scanners and Office use.
fn raw_pdf_picture(
    doc: &Document,
    dict: &Dictionary,
    data: &[u8],
    width: u32,
    height: u32,
) -> Result<GrayImage, String> {
    let is_mask = matches!(
        setting(doc, dict, b"ImageMask", b"IM"),
        Some(Object::Boolean(true))
    );
    let bits = if is_mask {
        1
    } else {
        setting(doc, dict, b"BitsPerComponent", b"BPC")
            .and_then(|v| v.as_i64().ok())
            .unwrap_or(8)
    };
    let space = setting(doc, dict, b"ColorSpace", b"CS");
    let palette = match space {
        Some(space) if !is_mask => indexed_shades(doc, space)?,
        _ => None,
    };
    let inverted = setting(doc, dict, b"Decode", b"D")
        .and_then(|v| v.as_array().ok())
        .and_then(|range| range.first())
        .and_then(|first| first.as_float().ok())
        .is_some_and(|first| first > 0.5);

    if !matches!(bits, 1 | 2 | 4 | 8 | 16) {
        return Err("a picture in the PDF has an unusual number of colours".to_string());
    }
    let bits = bits as usize;
    let (columns, rows) = (width as usize, height as usize);
    let channels = if is_mask || palette.is_some() {
        1
    } else {
        // A page can give a colour space a name of its own, so go by how much data there is.
        space
            .and_then(|space| channels_of(doc, space, 0))
            .unwrap_or_else(|| (data.len() / (columns * bits).div_ceil(8) / rows).clamp(1, 4))
    };
    let row_bytes = (columns * channels * bits).div_ceil(8);
    if data.len() < row_bytes * rows {
        return Err("a picture in the PDF is cut short".to_string());
    }
    let sample = |row: usize, index: usize| -> u32 {
        let at_bit = index * bits;
        let at = row * row_bytes + at_bit / 8;
        let byte = u32::from(data.get(at).copied().unwrap_or(0));
        if bits >= 8 {
            // The first byte of a 16-bit value is close enough.
            u32::from(
                data.get(row * row_bytes + index * bits / 8)
                    .copied()
                    .unwrap_or(0),
            )
        } else {
            (byte >> (8 - bits - at_bit % 8)) & ((1 << bits) - 1)
        }
    };
    let full = if bits >= 8 { 255 } else { (1u32 << bits) - 1 };
    Ok(GrayImage::from_fn(width, height, |x, y| {
        let (x, y) = (x as usize, y as usize);
        let first = x * channels;
        if let Some(palette) = &palette {
            let shade = palette.get(sample(y, first) as usize).copied();
            return Luma([shade.unwrap_or(255)]);
        }
        let part = |n: usize| sample(y, first + n) * 255 / full;
        let shade = match channels {
            3 => (part(0) * 299 + part(1) * 587 + part(2) * 114) / 1000,
            4 => {
                let ink = (part(0) * 299 + part(1) * 587 + part(2) * 114) / 1000 + part(3);
                255 - ink.min(255)
            }
            _ => part(0),
        };
        let shade = shade.min(255) as u8;
        Luma([if inverted { 255 - shade } else { shade }])
    }))
}

pub(crate) fn channels_of(doc: &Document, space: &Object, depth: usize) -> Option<usize> {
    let space = match space {
        Object::Reference(id) => doc.get_object(*id).ok()?,
        other => other,
    };
    match space {
        Object::Name(name) => match name.as_slice() {
            b"DeviceRGB" | b"RGB" | b"CalRGB" | b"Lab" => Some(3),
            b"DeviceCMYK" | b"CMYK" => Some(4),
            b"DeviceGray" | b"G" | b"CalGray" | b"Separation" | b"Indexed" | b"I" => Some(1),
            _ => None,
        },
        Object::Array(parts) if depth < 4 => match parts.first()?.as_name().ok()? {
            b"ICCBased" => {
                let profile = match parts.get(1)? {
                    Object::Reference(id) => doc.get_object(*id).ok()?,
                    other => other,
                };
                let count = profile.as_stream().ok()?.dict.get(b"N").ok()?;
                usize::try_from(count.as_i64().ok()?).ok()
            }
            b"DeviceN" => Some(parts.get(1)?.as_array().ok()?.len()),
            _ => channels_of(doc, parts.first()?, depth + 1),
        },
        _ => None,
    }
}

/// The brightness of each colour in a palette, if `space` is one.
pub(crate) fn indexed_shades(doc: &Document, space: &Object) -> Result<Option<Vec<u8>>, String> {
    /// 256 colours of up to 32 parts each.
    const MAX_PALETTE_BYTES: usize = 256 * 32;
    let resolved = |value: Option<&Object>| match value {
        Some(Object::Reference(id)) => doc.get_object(*id).ok().cloned(),
        other => other.cloned(),
    };
    let Ok(parts) = space.as_array() else {
        return Ok(None);
    };
    if !matches!(
        parts.first().map(Object::as_name),
        Some(Ok(b"Indexed" | b"I"))
    ) {
        return Ok(None);
    }
    let channels = parts.get(1).and_then(|base| channels_of(doc, base, 0));
    let table = match resolved(parts.get(3)) {
        Some(Object::String(bytes, _)) => Some(bytes),
        Some(Object::Stream(stream)) => stream
            .decompressed_content_with_limit(MAX_PALETTE_BYTES)
            .ok(),
        _ => None,
    };
    let (Some(channels), Some(table)) = (channels, table) else {
        return Err("the colours of a picture in the PDF could not be read".to_string());
    };
    Ok(Some(
        table
            .chunks_exact(channels.max(1))
            .map(|c| match *c {
                [r, g, b] => {
                    ((u32::from(r) * 299 + u32::from(g) * 587 + u32::from(b) * 114) / 1000) as u8
                }
                [c, m, y, k] => 255 - c.max(m).max(y).max(k),
                [shade] => shade,
                _ => 128,
            })
            .collect(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_waits_for_its_turn_and_gives_up_when_its_time_is_up() {
        let turns = Arc::new(Turns::new(1));
        let first = turns.wait().unwrap();

        DEADLINE.set(Some(Instant::now() + Duration::from_millis(30)));
        assert!(turns.wait().is_none());
        DEADLINE.set(None);

        let waiting = std::thread::spawn({
            let turns = turns.clone();
            move || turns.wait().is_some()
        });
        std::thread::sleep(Duration::from_millis(30));
        drop(first);
        assert!(waiting.join().unwrap());
        assert_eq!(turns.line().free, 1);
    }

    #[test]
    fn a_letter_does_not_wait_for_a_long_scan() {
        let turns = Arc::new(Turns::new(1));
        let page = turns.wait().unwrap();
        let read = Arc::new(Mutex::new(Vec::new()));
        let letter = std::thread::spawn({
            let (turns, read) = (turns.clone(), read.clone());
            move || {
                let _turn = turns.wait().unwrap();
                read.lock().unwrap().push("letter");
            }
        });
        while turns.line().waiting.is_empty() {
            std::thread::yield_now();
        }
        drop(page);
        let next = turns.wait().unwrap();
        read.lock().unwrap().push("next page of the scan");
        letter.join().unwrap();
        assert_eq!(*read.lock().unwrap(), ["letter", "next page of the scan"]);

        // One that runs out of time while it waits has no turn to give back.
        DEADLINE.set(Some(Instant::now()));
        assert!(turns.wait().is_none());
        DEADLINE.set(None);
        drop(next);
        assert_eq!(turns.line().free, 1);
        assert!(turns.line().waiting.is_empty());
    }

    #[tokio::test]
    async fn a_file_that_nobody_waits_for_gets_more_time() {
        let time = || {
            let _timer = FileTimer::start();
            DEADLINE.get().unwrap() - Instant::now()
        };
        let usual = reader().time_per_file;
        assert!(on_own_thread(time).await.unwrap() <= usual);
        let more = without_hurry(async { on_own_thread(time).await.unwrap() }).await;
        assert!(more > usual * 30, "{more:?}");
        // The thread may be the same one.
        assert!(on_own_thread(time).await.unwrap() <= usual);
    }
}
