/** What somebody has to know before they make a rule weaker, for a question. */
export function weakerQuestion(what: string, lost: string[]) {
  return {
    title: `Make this ${what} weaker?`,
    confirmLabel: 'Save anyway',
    message: (
      <div className="space-y-2">
        <ul className="list-disc pl-4 space-y-1">
          {lost.map((it) => (
            <li key={it}>{it}</li>
          ))}
        </ul>
        <p>It counts at once. What leaves until you change it back stays out, also after that.</p>
      </div>
    ),
  };
}
