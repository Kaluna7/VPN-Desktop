interface LogoProps {
  size?: number;
  className?: string;
}

/** Aegis mark: a shield drawn as the tunnel ring, with the signal notch inside. */
export function LogoMark({ size = 28, className }: LogoProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" className={className} role="img" aria-label="Aegis VPN">
      <path
        d="M16 2.5 27.5 6.6v9.2c0 7-4.8 11.4-11.5 13.7C9.3 27.2 4.5 22.8 4.5 15.8V6.6L16 2.5Z"
        fill="none"
        stroke="currentColor"
        strokeWidth="2"
        strokeLinejoin="round"
      />
      <circle cx="16" cy="15" r="5.2" fill="none" stroke="currentColor" strokeWidth="2" opacity="0.45" />
      <circle cx="16" cy="15" r="1.9" fill="currentColor" />
    </svg>
  );
}
