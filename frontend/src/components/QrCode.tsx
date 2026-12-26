interface QrCodeProps {
  /** The rows of the code, in which `1` is dark. */
  rows: string[];
  label: string;
}

/** The light border that readers need, in dots. */
const BORDER = 4;

/** Black on white in every theme, because many readers do not find codes that are light on dark. */
export function QrCode({ rows, label }: QrCodeProps) {
  if (rows.length === 0) return null;
  const side = rows.length + 2 * BORDER;
  const dots = rows.flatMap((row, y) =>
    [...row].flatMap((dot, x) => (dot === '1' ? [`M${x + BORDER} ${y + BORDER}h1v1h-1z`] : []))
  );
  return (
    <svg
      role="img"
      aria-label={label}
      viewBox={`0 0 ${side} ${side}`}
      shapeRendering="crispEdges"
      className="w-44 h-44 rounded-[var(--radius-sm)]"
    >
      <rect width={side} height={side} fill="#fff" />
      <path d={dots.join('')} fill="#000" />
    </svg>
  );
}
