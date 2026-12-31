import React from "react";
import {
  AbsoluteFill,
  Composition,
  Easing,
  Img,
  registerRoot,
  staticFile,
  Still,
  useCurrentFrame,
} from "remotion";
import "@fontsource-variable/dm-sans";
import "@fontsource/ibm-plex-mono/latin-500.css";
import { Mark, Port, cream, ink, mint, mono, orange } from "./Port";

const fps = 60,
  bpm = 132;
const progress = (t: number, start: number, span: number) => Math.min(1, Math.max(0, (t - start) / span));
const enter = (t: number, start = 0, span = 1) => Easing.bezier(0.19, 0.88, 0.27, 1)(progress(t, start, span));
const move = (t: number, start = 0, span = 1) => Easing.bezier(0.77, 0, 0.23, 1)(progress(t, start, span));
const style: React.CSSProperties = {
  fontFamily: "'DM Sans Variable', sans-serif",
  background: ink,
  color: cream,
  overflow: "hidden",
  fontWeight: 800,
};
const label: React.CSSProperties = {
  fontFamily: mono,
  fontSize: 27,
  fontWeight: 500,
  letterSpacing: "0.05em",
  textTransform: "uppercase",
};
function Headline({
  lines,
  t,
  size,
  accent = orange,
}: {
  lines: string[];
  t: number;
  size: number;
  accent?: string;
}) {
  return (
    <div
      style={{
        fontSize: size,
        fontWeight: 850,
        lineHeight: 1.02,
        letterSpacing: "-0.067em",
        whiteSpace: "nowrap",
      }}
    >
      {lines.map((line, i) => (
        <div
          key={line}
          style={{ overflow: "hidden", paddingBottom: ".13em", marginBottom: "-.13em", paddingRight: ".12em" }}
        >
          <div
            style={{
              transform: `translateY(${(1 - enter(t, 0.25 * i, 1.35)) * 120}%)`,
              color: i === lines.length - 1 ? accent : "inherit",
            }}
          >
            {line}
          </div>
        </div>
      ))}
    </div>
  );
}
function Signature({ dark = false }: { dark?: boolean }) {
  return (
    <div
      style={{
        display: "flex",
        alignItems: "center",
        gap: 14,
        fontSize: 56,
        letterSpacing: "-.06em",
        color: dark ? ink : cream,
      }}
    >
      <Mark size={69} color={dark ? ink : orange} />
      Gantry
    </div>
  );
}
function Chart({ t, hot = false, paper = false }: { t: number; hot?: boolean; paper?: boolean }) {
  return (
    <AbsoluteFill
      style={{
        background: paper
          ? "linear-gradient(118deg,#fff4d9,#ffcc96)"
          : hot
            ? "radial-gradient(ellipse at 75% 52%,#8e3725,#341d20 56%,#191d23)"
            : "radial-gradient(ellipse at 75% 52%,#165460,#0a303d 53%,#071f2c)",
      }}
    >
      <svg width="1920" height="1080" fill="none" stroke={paper ? "#bb6639" : hot ? "#ffb880" : "#79c3be"}>
        <defs>
          <pattern id="plot" width="96" height="96" patternUnits="userSpaceOnUse">
            <path d="M0 96V0H96" opacity=".17" />
            <path d="M0 6V0H6M90 0H96V6" opacity=".36" strokeWidth="2" />
          </pattern>
        </defs>
        <rect width="1920" height="1080" fill="url(#plot)" opacity=".55" />
        <g transform={`translate(${1420 + Math.sin(t * 0.38) * 56} 530) rotate(${t * 1.6})`} opacity=".35">
          {[265, 373, 488, 507, 616, 763].map((r) => (
            <circle
              key={r}
              r={r}
              strokeDasharray={r === 507 ? "2 9" : undefined}
              strokeWidth={r === 507 ? 14 : 1}
            />
          ))}
          <path d="M-990 0H990M0 -890V890M-750 750L750 -750M-750 -750L750 750" strokeDasharray="8 9" />
        </g>
        {Array.from({ length: 11 }, (_, i) => (
          <path
            key={i}
            d="M-220 422C-75 570 158 431 170 607S296 787 430 809S527 1088 803 1155"
            transform={`translate(${-i * 24 + t * 2} ${i * 21})`}
            opacity=".18"
          />
        ))}
      </svg>
    </AbsoluteFill>
  );
}

// Camera coordinates use the original 1280 × 720 browser viewport. Captures are at 2×.
type Shot = {
  image: string;
  box: [number, number, number, number];
  width?: number;
  highlight?: [number, number, number, number];
  click?: [number, number, number];
};
type Page = { at: number; section: string; title: string[]; size?: number; shot: Shot; sub?: string };
const pages: Page[] = [
  {
    at: 24,
    section: "01  /  Incoming file",
    title: ["Remove", "the macro."],
    size: 121,
    shot: { image: "clean-b", box: [262, 157, 582, 257], width: 972, click: [335, 386, 3.6] },
  },
  {
    at: 28,
    section: "01  /  Incoming file",
    title: ["Remove", "the macro."],
    size: 121,
    shot: { image: "clean-d", box: [258, 343, 382, 112], highlight: [270, 426, 195, 24] },
  },
  {
    at: 34,
    section: "01  /  Incoming file",
    title: ["Keep", "the plan."],
    shot: { image: "clean-c", box: [258, 443, 201, 117], width: 796, highlight: [275, 537, 90, 20] },
  },
  {
    at: 48,
    section: "02  /  Outgoing file",
    title: ["Maya clicks", "Send file."],
    size: 115,
    shot: { image: "send-b", box: [268, 366, 552, 133], width: 942, highlight: [277, 465, 110, 29] },
  },
  {
    at: 52,
    section: "02  /  Outgoing file",
    title: ["Gantry", "holds it."],
    sub: "Maya can’t approve\nher own transfer.",
    shot: { image: "send-b", box: [850, 191, 392, 318], width: 886, highlight: [870, 210, 102, 22] },
  },
  {
    at: 58,
    section: "02  /  Outgoing file",
    title: ["Tom reads", "the plan."],
    size: 125,
    shot: { image: "rev-b", box: [133, 225, 434, 217], width: 976, highlight: [144, 346, 242, 22] },
  },
  {
    at: 64,
    section: "02  /  Outgoing file",
    title: ["He approves", "the release."],
    size: 111,
    shot: { image: "rev-d", box: [420, 251, 440, 201], width: 967, click: [777, 433, 3.65] },
  },
  {
    at: 68,
    section: "02  /  Outgoing file",
    title: ["He approves", "the release."],
    size: 111,
    shot: { image: "rev-e", box: [263, 315, 203, 56], width: 888, highlight: [372, 323, 61, 21] },
  },
  {
    at: 70,
    section: "03  /  Partner access",
    title: ["One day.", "One download."],
    size: 101,
    shot: { image: "share-b", box: [263, 430, 390, 70], width: 885, highlight: [278, 464, 220, 24] },
  },
  {
    at: 74,
    section: "03  /  Partner access",
    title: ["One day.", "One download."],
    size: 101,
    shot: { image: "part-c", box: [401, 271, 478, 231], width: 928, highlight: [607, 360, 110, 29] },
  },
  {
    at: 78,
    section: "03  /  Partner access",
    title: ["Wrong", "version?"],
    shot: { image: "back-b", box: [852, 549, 383, 135], width: 954, click: [912, 657, 4.48] },
  },
  {
    at: 83,
    section: "03  /  Partner access",
    title: ["Link", "revoked."],
    sub: "Downloaded copies\nremain accessible.",
    shot: { image: "part-d", box: [415, 346, 450, 81], width: 984 },
  },
];

function CloseUp({ shot, t }: { shot: Shot; t: number }) {
  const [x, y, w, h] = shot.box,
    width = shot.width ?? 982,
    z = width / w,
    height = h * z;
  const c = shot.click,
    a = shot.highlight,
    opening = enter(t, 0, 0.89);
  const arrive = c ? enter(t, c[2] - 2, 1.88) : 0,
    tap = c ? progress(t, c[2] - 0.1, 0.5) : 0;
  const px = c ? (c[0] - x) * z + (1 - arrive) * 170 : 0,
    py = c ? (c[1] - y) * z + (1 - arrive) * 150 : 0;
  return (
    <div
      style={{
        position: "absolute",
        top: 554 - height / 2,
        right: 118,
        width,
        height,
        transform: `translateX(${(1 - opening) * 180}px) scale(${0.97 + 0.03 * opening + 0.004 * t})`,
        opacity: opening,
      }}
    >
      <div
        style={{
          position: "absolute",
          inset: -21,
          background: "#fffefa",
          borderRadius: 30,
          boxShadow: "0 36px 75px #00162266",
        }}
      />
      <div style={{ position: "absolute", inset: 0, overflow: "hidden", borderRadius: 9 }}>
        <Img
          src={staticFile(shot.image + ".png")}
          style={{ position: "absolute", width: 1280 * z, height: 720 * z, top: -y * z, left: -x * z }}
        />
        {a && (
          <div
            style={{
              position: "absolute",
              left: (a[0] - x) * z,
              top: (a[1] - y) * z,
              width: a[2] * z * enter(t, 1.1, 1.1),
              height: a[3] * z,
              background: "#ffbe4e88",
              mixBlendMode: "multiply",
            }}
          />
        )}
      </div>
      {c && (
        <svg
          width="150"
          height="150"
          style={{
            position: "absolute",
            left: px - 70,
            top: py - 70,
            opacity: enter(t, c[2] - 2.1, 0.55),
            overflow: "visible",
          }}
        >
          <circle
            cx="70"
            cy="70"
            r={14 + tap * 64}
            stroke={orange}
            fill="none"
            strokeWidth="6"
            opacity={tap > 0 ? 1 - tap : 0}
          />
          <g transform={`translate(70 70) scale(${1 - 0.2 * Math.sin(Math.PI * tap)})`}>
            <path
              d="M0 0L5 57L19 43L32 68L44 62L31 38L52 36Z"
              stroke={ink}
              strokeWidth="4"
              strokeLinejoin="round"
              fill={orange}
            />
          </g>
        </svg>
      )}
    </div>
  );
}
function Detail({ b }: { b: number }) {
  const page = pages.filter((p) => p.at <= b).at(-1)!;
  const t = b - page.at,
    previous = pages[pages.indexOf(page) - 1];
  const repeated = page.title[0] === previous?.title[0],
    paper = b >= 70;
  return (
    <>
      <Chart t={b / 2.2} paper={paper} />
      <div style={{ position: "absolute", top: 79, left: 112 }}>
        <Signature dark={paper} />
      </div>
      <div
        style={{
          position: "absolute",
          left: 115,
          color: paper ? ink : cream,
          top: 531,
          transform: "translateY(-50%)",
        }}
      >
        <div style={{ ...label, marginBottom: 40, color: paper ? "#903318" : mint }}>
          {page.section}
        </div>
        <Headline
          lines={page.title}
          t={repeated ? 6 : t + 0.27}
          size={page.size ?? 151}
          accent={paper ? "#af3414" : page.at === 34 || page.at === 68 ? mint : "#ff8651"}
        />
        {page.sub && (
          <div
            style={{
              fontSize: 43,
              fontWeight: 500,
              letterSpacing: "-.025em",
              lineHeight: 1.23,
              whiteSpace: "pre-line",
              marginTop: 41,
              opacity: enter(t, 1, 0.83),
            }}
          >
            {page.sub}
          </div>
        )}
      </div>
      <CloseUp shot={page.shot} t={t} />
      <div
        style={{
          position: "absolute",
          left: 116,
          right: 116,
          bottom: 85,
          height: 3,
          background: paper ? "#092b3626" : "#ffffff29",
        }}
      >
        <div
          style={{
            height: "100%",
            width: 100 * progress(b, b < 40 ? 24 : b < 70 ? 48 : 70, b < 40 ? 16 : b < 70 ? 22 : 18) + "%",
            background: paper ? ink : mint,
          }}
        />
      </div>
    </>
  );
}
function Macro({ b }: { b: number }) {
  const t = b - 8,
    lift = enter(t, 0.45, 1.55);
  return (
    <>
      <Chart t={t} hot />
      <div style={{ position: "absolute", left: 112, top: 82 }}>
        <Signature />
      </div>
      <div style={{ position: "absolute", top: 321, left: 110 }}>
        <Headline
          lines={["So did", "a macro."]}
          size={185}
          t={t + 0.1}
          accent="#ff8454"
        />
      </div>
      <div
        style={{
          position: "absolute",
          top: 201,
          left: 1170,
          transform: `rotate(${9 - lift * 19}deg) translateY(${-32 + Math.sin(t * 0.66) * 9}px)`,
        }}
      >
        <svg width="520" height="710" viewBox="0 0 520 710">
          <path d="M0 0H390L520 130V682H0Z" fill={cream} />
          <path d="M390 0V130H520Z" fill="#d4ac82" />
          <path
            d="M39 75H329M39 184H476M39 224H417M39 264H448M39 304H391M39 344H468M39 384H404M39 424H391M39 464H468M39 504H404M39 544H250"
            stroke={ink}
            strokeWidth="15"
            opacity=".36"
          />
          <text x="38" y="639" fontFamily={mono} fontWeight="500" fontSize="44" fill={ink}>
            berth-plan.docm
          </text>
        </svg>
      </div>
      <div
        style={{
          position: "absolute",
          top: 325,
          left: 1065,
          width: 683,
          height: 382,
          background: orange,
          boxShadow: "10px 22px 0 #491e1b66",
          color: "#311d1b",
          display: "grid",
          placeContent: "center",
          textAlign: "center",
          transform: `rotate(${-10 + lift * 16}deg) scale(${0.55 + 0.45 * lift + 0.012 * t})`,
          opacity: lift,
        }}
      >
        <div style={{ fontSize: 168, letterSpacing: "-.1em", lineHeight: 1.1 }}>&lt;/&gt;</div>
        <div style={{ ...label, fontSize: 39, marginTop: 22 }}>VBA macro</div>
      </div>
    </>
  );
}
function Brand({ b }: { b: number }) {
  const t = b - 16;
  return (
    <AbsoluteFill style={{ background: orange, color: ink, justifyContent: "center", alignItems: "center" }}>
      <div
        style={{
          display: "flex",
          alignItems: "center",
          gap: 48,
          transform: `scale(${0.74 + 0.26 * enter(t, 0, 1.45) + 0.004 * t})`,
        }}
      >
        <Mark size={318} color={ink} />
        <div style={{ fontSize: 326, lineHeight: 1, letterSpacing: "-.079em", paddingRight: 18 }}>Gantry</div>
      </div>
      <div
        style={{
          fontSize: 72,
          letterSpacing: "-.046em",
          fontWeight: 600,
          marginTop: 62,
          opacity: enter(t, 1, 0.8),
          transform: `translateY(${40 * (1 - enter(t, 1, 1.2))}px)`,
        }}
      >
        Open-source file security
      </div>
    </AbsoluteFill>
  );
}
function Harbour({ b, cover = false }: { b: number; cover?: boolean }) {
  const closing = b >= 88,
    night = b >= 40 && !closing,
    end = b >= 100 || cover;
  const t = cover ? 21 : b - (closing ? 88 : night ? 40 : 0);
  const lift = cover
    ? 0
    : !closing
      ? -47 * (1 - enter(t, 0, 2.2)) + 23 * Math.sin(0.84 * t)
      : 85 * (1 - move(t, 1, 9));
  return (
    <AbsoluteFill style={{ color: night ? cream : ink }}>
      <Port
        time={t / 2.2}
        night={night}
        lift={lift}
        load={night || (closing && !cover) ? "MARCH" : "BERTH 04"}
      />
      {!end && (
        <>
          {!closing && (
            <div style={{ position: "absolute", top: 77, left: 111 }}>
              <Signature dark={!night} />
            </div>
          )}
          <div
            style={{
              position: "absolute",
              left: 104,
              top: closing ? 89 : night ? 248 : 264,
            }}
          >
            {closing ? (
              <>
                <Headline lines={["Check what", "comes in."]} size={113} t={t + 0.2} accent={ink} />
                <div style={{ marginTop: 20 }}>
                  <Headline lines={["Control what", "goes out."]} size={113} t={t - 4.1} accent="#ae3214" />
                </div>
              </>
            ) : (
              <Headline
                lines={
                  night
                    ? ["A supplier needs", "the harbour plan."]
                    : ["A berth plan", "just landed."]
                }
                size={night ? 116 : 147}
                t={t + (night ? 0.42 : 1.2)}
                accent={night ? "#ffb079" : "#a83417"}
              />
            )}
          </div>
        </>
      )}
      {end && (
        <div
          style={{
            position: "absolute",
            left: 109,
            top: 129,
            opacity: cover ? 1 : enter(t, 12, 0.78),
            transform: `translateY(${cover ? 0 : 50 * (1 - enter(t, 12, 1.45))}px)`,
          }}
        >
          <div style={{ display: "flex", gap: 25, alignItems: "center", marginLeft: -4 }}>
            <Mark color={ink} size={201} />
            <div style={{ fontSize: 212, lineHeight: 1, letterSpacing: "-.08em" }}>Gantry</div>
          </div>
          <div style={{ fontSize: 66, letterSpacing: "-.055em", fontWeight: 650, marginTop: 26 }}>
            Open-source file security
          </div>
          <div
            style={{
              ...label,
              textTransform: "none",
              display: "inline-flex",
              background: ink,
              color: cream,
              fontSize: 35,
              padding: "18px 29px",
              marginTop: 32,
              letterSpacing: "-.015em",
            }}
          >
            {cover ? "▶  Watch the film   /   0:51" : "github.com/yumaitau/gantry"}
          </div>
        </div>
      )}
      {end && !cover && (
        <div
          style={{
            position: "absolute",
            bottom: 0,
            left: 0,
            right: 0,
            padding: "19px 0 22px",
            fontSize: 24,
            fontWeight: 550,
            textAlign: "center",
            background: "#071f2dec",
            color: cream,
          }}
        >
          Gantry 0.1.1 demo · Fictional files and people{" "}
          / Music · “Trap Culture” by Sebastián Lorca Díez (BASE RAP) · CC BY 3.0 · Edited
        </div>
      )}
    </AbsoluteFill>
  );
}
function Film() {
  const b = (useCurrentFrame() * bpm) / (fps * 60);
  const boundary = [8, 16, 24, 40, 48, 88, 100].find((n) => Math.abs(n - b) < 0.62);
  return (
    <AbsoluteFill style={style}>
      {b < 8 || (b >= 40 && b < 48) || b >= 88 ? (
        <Harbour b={b} />
      ) : b < 16 ? (
        <Macro b={b} />
      ) : b < 24 ? (
        <Brand b={b} />
      ) : (
        <Detail b={b} />
      )}
      {boundary && (
        <AbsoluteFill
          style={{
            background: boundary === 16 || boundary === 88 ? orange : ink,
            transform: `translateX(${-109 + 218 * move(b, boundary - 0.62, 1.24)}%) skewX(-9deg) scaleX(1.12)`,
          }}
        />
      )}
    </AbsoluteFill>
  );
}
function Poster() {
  return (
    <AbsoluteFill style={style}>
      <Harbour b={0} cover />
    </AbsoluteFill>
  );
}
function Root() {
  return (
    <>
      <Composition
        id="Gantry"
        component={Film}
        width={1920}
        height={1080}
        fps={fps}
        durationInFrames={Math.round((112 * 60 * fps) / bpm)}
      />
      <Still id="Cover" component={Poster} width={1920} height={1080} />
    </>
  );
}
registerRoot(Root);
