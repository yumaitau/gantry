import React from "react";

export const ink = "#092b36",
  cream = "#fff5dd",
  orange = "#ff612b",
  mint = "#69e5c1";
export const mono = "'IBM Plex Mono', monospace";
const series = (n: number) => Array.from({ length: n }, (_, i) => i);
const wave = Math.sin;

// Draw the truss and hoist separately so the trolley can carry the load.
export function Mark({ color = orange, size = 80 }: { color?: string; size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="20 24 216 216"
      fill="none"
      stroke={color}
      strokeWidth={10}
      strokeLinejoin="round"
      strokeLinecap="round"
    >
      <path d="M34 66H222M50 94H206M34 66L50 94L70 66L90 94L110 66L128 94L146 66L166 94L186 66L206 94L222 66M46 98V206M76 98V190M46 102L76 126L46 150L76 174L46 198M210 98V206M180 98V190M210 102L180 126L210 150L180 174L210 198" />
      <path d="M28 226L90 194M228 226L166 194" strokeWidth={14} />
      <path d="M104 44H152V66H104Z M112 122H144V142H112Z" fill={color} />
      <path d="M118 96V122M138 96V122M128 142V156C146 160 148 184 128 186C114 186 108 176 111 166" />
    </svg>
  );
}

function WharfCrane({ x, s }: { x: number; s: number }) {
  return (
    <g
      transform={`translate(${x} 800) scale(${s})`}
      fill="currentColor"
      stroke="currentColor"
      strokeLinejoin="round"
    >
      <path d="M0 0L35 -152H83L131 0H108L72 -110H45L20 0ZM36 -178H80V-144H36Z" />
      <path
        d="M-96 -180H166M-40 -174L52 -261L138 -177M42 -175L52 -261L71 -178M-64 -180V-100"
        strokeWidth="4"
        fill="none"
      />
      <path d="M-104 -188H179V-177H-104ZM83 -207H132V-181H83Z" />
      <path d="M-82 -103H-46V-86H-82Z" />
    </g>
  );
}

function Vessel({ t, night }: { t: number; night: boolean }) {
  return (
    <g transform={`translate(${-125 + ((t * 17) % 630)} ${892 + wave(t * 0.83) * 2})`}>
      <path d="M-60 12H888L802 23H-80" fill="#fff4cf" opacity=".52" />
      <path d="M62 -99H835L866 -120H917L858 -14L822 7H124L74 -29Z" fill="#092734" />
      <path d="M103 -33H869L845 -4H140Z" fill="#d84626" />
      <path d="M145 -102V-198H239V-102M127 -199V-221H254V-199Z" fill={cream} />
      <path
        d="M150 -212H249M164 -188V-116M209 -183V-119M174 -244V-224M104 -107H260"
        stroke={ink}
        strokeWidth="8"
        strokeDasharray="13 6"
      />
      <path d="M198 -265V-220M175 -249H220M887 -165V-120M869 -145H899" stroke={ink} strokeWidth="4" />
      <path d="M99 -100V-167H134V-100Z" fill={ink} />
      <path d="M99 -151H134" stroke={orange} strokeWidth="13" />
      {series(20).map((i) => {
        const x = 263 + (i % 5) * 111,
          y = -147 - Math.floor(i / 5) * 48;
        if (i === 19 || i === 15 || i === 16) return null;
        return (
          <g key={i} transform={`translate(${x} ${y})`}>
            <rect
              width="108"
              height="46"
              fill={["#df4e29", "#11646d", "#e29748", "#f4773e", "#195159", "#edb578", "#116974"][(i * 3) % 7]}
            />
            <path d="M1 3H107" stroke="#ffd397" strokeWidth="3" opacity=".6" />
            <path d="M6 25H104" stroke={ink} strokeWidth="36" opacity=".22" strokeDasharray="4 7" />
          </g>
        );
      })}
      <path
        d="M833 -83H883M760 -67H802"
        stroke={night ? "#ffcc7a" : "#fff1cb"}
        strokeWidth="7"
        strokeDasharray="8 4"
      />
      <path d="M120 9L88 15H-64M846 8L882 -3L918 6H961" stroke={cream} strokeWidth="4" fill="none" />
    </g>
  );
}

function Trolley({ x, y, plan, t }: { x: number; y: number; plan: string; t: number }) {
  const tilt = wave(t * 1.85) * 1.9;
  return (
    <g>
      <path d="M1760 878L1795 57H1934L2110 882H2050L1886 161H1840L1814 878Z" fill={ink} />
      <path d="M1740 884L1785 90H1829L1783 884Z" fill="#14515b" />
      <path d="M947 59L1816 -128M1064 78L1855 -120" stroke={ink} strokeWidth="7" />
      <path d="M941 59H2020V146H977Z" fill={ink} />
      <path d="M963 68H2014V125H990Z" fill="#1e535b" />
      {series(10).map((i) => (
        <path key={i} d={`M${963 + i * 110} 64l55 63 55-63`} fill="none" stroke={ink} strokeWidth="11" />
      ))}
      <path d="M946 55H2014M980 132H2014" stroke={ink} strokeWidth="13" />
      <path d="M962 51V27H1978M975 41H1955" stroke={ink} strokeWidth="4" fill="none" />
      <path d="M985 39H1984" stroke={ink} strokeWidth="25" strokeDasharray="4 53" />
      <path d="M1720 870H2040V1100H1720Z" fill={ink} />
      <path d="M1690 869H2010" stroke="#e05121" strokeWidth="15" />
      <path d="M1709 896H1955" stroke="#f4ac51" strokeWidth="13" strokeDasharray="24 17" />
      <g transform={`translate(${x} 137)`}>
        <path d="M-73 -83H73V19H-73Z" fill="#dc4521" />
        <path d="M-73 -74H73V-2H-73Z" fill={orange} />
        <path d="M-54 -30H54" stroke="#973019" strokeWidth="34" strokeDasharray="7 10" />
        <g transform={`rotate(${tilt})`}>
          <path d={`M-54 19L-18 ${y}M54 19L18 ${y}M-29 19L-9 ${y}M29 19L9 ${y}`} stroke={ink} strokeWidth="5" />
          <g transform={`translate(0 ${y})`}>
            <path d="M-37 0H37L21 45H-21Z" fill={ink} />
            <path d="M-24 12H24" stroke="#ffb742" strokeWidth="10" strokeDasharray="8 6" />
            <path d="M0 35V50C25 53 21 85 0 85C-12 85 -19 74 -16 65" stroke={ink} strokeWidth="10" fill="none" />
            <path d="M-122 158L0 77L87 158" fill="none" stroke={ink} strokeWidth="6" />
            <g transform="translate(-163 155)">
              <path d="M7 10H265L339 83V405H7Z" fill={ink} />
              <path d="M0 0H252L326 74V393H0Z" fill="#fffaf0" stroke={ink} strokeWidth="5" />
              <path d="M252 0V74H326" fill="#efbe83" stroke={ink} strokeWidth="5" />
              <text x="24" y="62" fontSize="40" fontWeight="900" letterSpacing="-2" fill={ink}>
                {plan}
              </text>
              <g transform="translate(23 96)">
                <path d="M0 0H280V190H0Z" fill="#acd9cf" />
                <path d="M0 0H130V29H74V66H148V84H74V130H208V150H88V190H0Z" fill="#235969" />
                <path
                  d="M0 20H280M0 60H280M0 100H280M0 140H280M0 180H280M40 0V190M80 0V190M120 0V190M160 0V190M200 0V190M240 0V190"
                  stroke="white"
                  opacity=".45"
                />
                <path
                  d="M102 107H220Q265 107 265 54V0"
                  stroke={ink}
                  strokeWidth="4"
                  strokeDasharray="7 6"
                  fill="none"
                />
                <path d="M96 95H162L181 107L162 119H96Z" fill={orange} stroke={ink} strokeWidth="3" />
                <circle cx="209" cy="47" r="23" fill="none" stroke={ink} strokeWidth="2" />
                <path d="M209 12L215 48L209 82L203 48ZM178 47H240" stroke={ink} fill={ink} strokeWidth="2" />
              </g>
              <text x="23" y="352" fontFamily={mono} fontSize="29" fill={ink}>
                {plan === "BERTH 04" ? "berth-plan.docm" : "harbour-plan.txt"}
              </text>
            </g>
          </g>
        </g>
      </g>
    </g>
  );
}

export function Port({
  time: t,
  night = false,
  load = "BERTH 04",
  lift = 0,
}: {
  time: number;
  night?: boolean;
  load?: string;
  lift?: number;
}) {
  const sunX = 1370,
    sunY = night ? 578 : 522;
  return (
    <svg width="1920" height="1080" viewBox="0 0 1920 1080" style={{ position: "absolute", inset: 0 }}>
      <defs>
        <linearGradient id="sky" x2="0" y2="1">
          <stop stopColor={night ? "#072633" : "#ffefcf"} />
          <stop offset=".54" stopColor={night ? "#1f5666" : "#ffdda5"} />
          <stop offset=".76" stopColor={night ? "#e58b65" : "#ffa067"} />
        </linearGradient>
        <linearGradient id="water" x2="0" y2="1">
          <stop stopColor={night ? "#387482" : "#448c8d"} />
          <stop offset="1" stopColor={night ? "#071f2e" : "#0a3846"} />
        </linearGradient>
        <linearGradient id="sun" x2="0" y2="1">
          <stop stopColor={night ? "#fff4c6" : "#ff742b"} />
          <stop offset="1" stopColor={night ? "#ffc280" : "#fc4122"} />
        </linearGradient>
      </defs>
      <rect width="1920" height="1080" fill="url(#sky)" />
      {night &&
        series(48).map((i) => (
          <circle
            key={i}
            cx={(i * 173) % 1920}
            cy={(i * i * 71) % 500}
            r={1.1 + (i % 3) * 0.45}
            fill={cream}
            opacity={0.41 + 0.3 * wave(i + t)}
          />
        ))}
      <circle cx={sunX} cy={sunY + t * 0.9} r="367" fill="url(#sun)" />
      {series(6).map((i) => (
        <path
          key={i}
          d={`M${[700, 950, 1480, 100, 1620, -250][i] + t * (2 + i)} ${[248, 626, 329, 665, 520, 580][i]}l300 -7 109 8-54 4h-387Z`}
          fill={cream}
          opacity={night ? 0.13 : 0.52}
        />
      ))}
      {series(5).map((i) => (
        <path
          key={i}
          transform={`translate(${900 + i * 41 + t * 10} ${191 + wave(i * 4) * 28 + 7 * wave(t + i)}) scale(${0.58 + i * 0.11})`}
          d={`M-23 ${-8 + wave(i + t * 4) * 9}Q-6 -8 0 4 Q6 -10 21 ${-10 + wave(i + t * 4) * 9}`}
          fill="none"
          stroke={night ? cream : ink}
          strokeWidth="4"
        />
      ))}
      <path
        d="M0 701L222 658L292 681L402 661L632 733L792 691L973 730L1155 671L1268 693L1477 633L1583 641L1764 580L1920 610V830H0Z"
        fill={night ? "#454b54" : "#d17c59"}
      />
      <g color={night ? "#103747" : "#376268"}>
        {series(59).map((i) => (
          <rect
            key={i}
            x={i * 34}
            y={712 + 28 * wave(i * 37) + (i % 5) * 8}
            width={34 + (i % 7) * 5}
            height="106"
            fill="currentColor"
          />
        ))}
        <WharfCrane x={32} s={0.6} />
        <WharfCrane x={829} s={0.57} />
        <WharfCrane x={980} s={0.78} />
        <WharfCrane x={1530} s={0.62} />
        <WharfCrane x={1660} s={0.83} />
        <path d="M0 780H1920V815H0Z" fill="currentColor" />
        {series(52).map((i) => (
          <path
            key={i}
            d={`M${i * 37} ${751 + (i % 3) * 11}h${3 + (i % 7)}`}
            stroke="#ffcd82"
            strokeWidth="4"
            opacity={night ? 0.92 : 0.32}
          />
        ))}
      </g>
      <rect y="805" width="1920" height="275" fill="url(#water)" />
      {series(118).map((i) => {
        const x = ((i * 277 + t * (8 + (i % 12))) % 2170) - 150;
        return (
          <rect
            key={i}
            x={x}
            y={810 + ((i * 61) % 268) + wave(t * 1.4 + i) * 2}
            width={30 + 64 * (1 + wave(i * 43 + t))}
            height={2 + (i % 5)}
            rx="2"
            fill={Math.abs(x + 60 - sunX) < 208 ? "#ffc47f" : i % 4 === 1 ? "#0c3947" : "#94d5c9"}
            opacity={0.22 + (i % 5) * 0.105}
          />
        );
      })}
      <Vessel t={t} night={night} />
      <Trolley x={1380 + 32 * wave(t * 0.54)} y={82 + lift} plan={load} t={t} />
    </svg>
  );
}
