# The film

[![What file security should have been: download the film](cover.png)](gantry.mp4?raw=true)

GitHub does not play videos from a repository, so a click downloads [gantry.mp4](gantry.mp4?raw=true) (9 MB). It is 51 seconds long, with music and no speech. It shows a macro taken out of a document, a
script found in an archive inside other files, a sensitive file that waits until somebody else has read and approved it, a link for a
partner that ends after a day or one download, a release that is taken back, an email that is held, and the audit log.

## What is real in it

| Part | Where it comes from |
|---|---|
| The console and the partner's page | The real pages of Gantry 0.1.1, photographed step by step in a browser on a private copy. The film adds the pointer, the camera, the light on some parts, and the cuts between the pictures. It is not a recording of a window, and the waiting between the steps is left out |
| The results | What 0.1.1 said about these files: scores, reasons, checksums, and entries in the log |
| The people, the companies, and the files | Made up. The files are harmless stand-ins. No real malware was used |

## What the captions mean

| Caption | More exactly |
|---|---|
| Sensitive file leaving? It waits. | The file is marked `TLP:AMBER` and goes out as `TLP:CLEAR`. A file with the lowest marking in which nothing is found can leave without a person, if the transfer policy lets it |
| Somebody else decides. | Whoever sent a file cannot approve it. [What that does not cover](../SECURITY_ASSURANCE.md) |
| For one day. For one download. | These are the settings that Tom chose for this link. A download that breaks off does not count, three times at most |
| Wrong file? End the link. | Nobody gets the file through the link after that. Whoever has downloaded it before keeps their copy |
| Sensitive email? Held. | The [mail gateway](../EMAIL.md) found a number that the policy does not let through |

The partner's page in the film still names the marking that the file had before it was released. That is how 0.1.1 shows it.

Nobody outside the project has assessed Gantry yet. [Security assurance](../SECURITY_ASSURANCE.md) says what is tested, how to
check it yourself, and where each claim ends.

## Credit

Music: [Trap Culture](https://archive.org/details/BASERAP_20180210_0120) by Sebastián Lorca Díez (BASE RAP), under
[Creative Commons Attribution 3.0](https://creativecommons.org/licenses/by/3.0/). It was edited for this film: cut, faded, and made louder.
**The Apache licence of this repository does not cover the music.**

Whoever shows the film gives this credit with it, in the description of a video for example:

```text
Music: "Trap Culture" by Sebastián Lorca Díez (BASE RAP)
https://archive.org/details/BASERAP_20180210_0120
Creative Commons Attribution 3.0, https://creativecommons.org/licenses/by/3.0/
Edited: cut, faded, and made louder
```

The artist's page on the Internet Archive named this licence on 30 December 2026. The full title there is "TRAP CULTURE TRAP
BEAT 2018 BASE DE RAP HIP HOP INSTRUMENTAL BEAT FREE USE [ BASE RAP]".

The film was made with [Bloodshot](https://github.com/anomalyco/bloodshot).
