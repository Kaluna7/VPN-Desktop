interface FlagProps {
  countryCode: string;
  className?: string;
}

/** Drawn flags: Singapore and United States. Sized by the caller. */
export function CountryFlag({ countryCode, className }: FlagProps) {
  const code = countryCode.toUpperCase();
  if (code === 'SG') {
    return (
      <svg viewBox="0 0 30 20" className={className} role="img" aria-label="Singapore flag">
        <rect width="30" height="10" fill="#ed2939" />
        <rect y="10" width="30" height="10" fill="#ffffff" />
        <circle cx="7.4" cy="5" r="3.6" fill="#ffffff" />
        <circle cx="8.8" cy="5" r="3" fill="#ed2939" />
        <g fill="#ffffff">
          <circle cx="11.2" cy="3.2" r="0.62" />
          <circle cx="12.9" cy="4.2" r="0.62" />
          <circle cx="12.6" cy="6.1" r="0.62" />
          <circle cx="10.8" cy="7" r="0.62" />
          <circle cx="9.3" cy="5.6" r="0.62" />
        </g>
      </svg>
    );
  }
  if (code === 'US') {
    const stripes = Array.from({ length: 13 }, (_, i) => i);
    return (
      <svg viewBox="0 0 30 20" className={className} role="img" aria-label="United States flag">
        <rect width="30" height="20" fill="#ffffff" />
        {stripes.map((i) =>
          i % 2 === 0 ? <rect key={i} y={(i * 20) / 13} width="30" height={20 / 13} fill="#b22234" /> : null,
        )}
        <rect width="13" height={(20 / 13) * 7} fill="#3c3b6e" />
        {Array.from({ length: 9 }, (_, row) =>
          Array.from({ length: 5 }, (_, col) => (
            <circle
              key={`${row}-${col}`}
              cx={1.4 + col * 2.6}
              cy={1.1 + row * 1.15}
              r="0.42"
              fill="#ffffff"
            />
          )),
        )}
      </svg>
    );
  }
  return (
    <svg viewBox="0 0 30 20" className={className} role="img" aria-label="Location">
      <rect width="30" height="20" rx="2" fill="currentColor" opacity="0.25" />
    </svg>
  );
}
