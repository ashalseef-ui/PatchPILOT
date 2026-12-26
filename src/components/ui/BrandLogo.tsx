import { Shield } from 'lucide-react';
import { useState } from 'react';

export const BRAND_LOGO_SRC = '/assets/aistudio/SeefPatchPulse_a7b021d1.jpg';

export type BrandLogoSize = 'xs' | 'sm' | 'md' | 'lg';

const MARK_SIZE_CLASS: Record<BrandLogoSize, string> = {
  xs: 'w-6 h-6',
  sm: 'w-9 h-9',
  md: 'w-11 h-11',
  lg: 'w-14 h-14',
};

const TEXT_SIZE_CLASS: Record<BrandLogoSize, string> = {
  xs: 'text-sm leading-none',
  sm: 'text-base leading-none',
  md: 'text-lg leading-none',
  lg: 'text-xl leading-none',
};

const SUBTITLE_SIZE_CLASS: Record<BrandLogoSize, string> = {
  xs: 'text-[8px]',
  sm: 'text-[9px]',
  md: 'text-[10px]',
  lg: 'text-[11px]',
};

/**
 * Clipped square shield-pulse emblem extracted directly from the official
 * SeefPatchPulse raster asset so it renders sharply on both light and dark surfaces.
 */
export function BrandMark({
  size = 'md',
  className = '',
}: {
  size?: BrandLogoSize;
  className?: string;
}) {
  const [imgError, setImgError] = useState(false);

  return (
    <span
      className={`relative inline-flex items-center justify-center overflow-hidden rounded-[22%] bg-[#0a2342] ring-1 ring-black/10 dark:ring-white/15 shrink-0 select-none ${MARK_SIZE_CLASS[size]} ${className}`}
    >
      {imgError ? (
        <Shield className="w-3/5 h-3/5 text-sky-400" aria-hidden="true" />
      ) : (
        <img
          src={BRAND_LOGO_SRC}
          alt=""
          aria-hidden="true"
          referrerPolicy="no-referrer"
          draggable={false}
          onError={() => setImgError(true)}
          className="absolute max-w-none max-h-none pointer-events-none select-none"
          style={{
            width: '478.5%',
            height: '478.5%',
            left: '-48.83%',
            top: '-189.02%',
          }}
        />
      )}
    </span>
  );
}

/**
 * Horizontal SeefPatchPulse brand lockup for light hero cards such as the AuthGate header,
 * pairing the official clipped shield badge with crisp wordmark & subtitle typography.
 */
export function BrandFullLockup({ className = '' }: { className?: string }) {
  return (
    <div className={`flex items-center justify-center gap-3.5 py-1.5 select-none ${className}`}>
      <BrandMark size="lg" />
      <div className="min-w-0 text-left">
        <div className="font-display text-2xl tracking-tight text-slate-900 leading-none">
          <span className="font-bold">Seef</span>
          <span className="font-medium">Patch</span>
          <span className="font-bold text-sky-500">Pulse</span>
        </div>
        <div className="text-[10.5px] tracking-[0.07em] uppercase text-slate-500 font-semibold mt-1.5">
          Al Seef • Internal Patch Management
        </div>
      </div>
    </div>
  );
}

/**
 * Main SeefPatchPulse navigation & header brand lockup with optional subtitle.
 */
export function BrandLogo({
  size = 'md',
  showWordmark = true,
  showSubtitle = false,
  wordmarkClassName = '',
  className = '',
}: {
  size?: BrandLogoSize;
  showWordmark?: boolean;
  showSubtitle?: boolean;
  wordmarkClassName?: string;
  className?: string;
}) {
  return (
    <span className={`inline-flex items-center gap-2.5 whitespace-nowrap shrink-0 ${className}`}>
      <BrandMark size={size} />
      {showWordmark && (
        <span className={`flex flex-col items-start min-w-0 ${wordmarkClassName}`}>
          <span
            className={`font-display tracking-tight text-[var(--pp-text)] ${TEXT_SIZE_CLASS[size]}`}
          >
            <span className="font-bold">Seef</span>
            <span className="font-medium">Patch</span>
            <span className="font-bold text-sky-500">Pulse</span>
          </span>
          {showSubtitle && (
            <span
              className={`hidden sm:block font-sans font-semibold tracking-[0.06em] uppercase text-[var(--pp-text-muted)] mt-0.5 leading-tight ${SUBTITLE_SIZE_CLASS[size]}`}
            >
              Al Seef • Internal Patch Management
            </span>
          )}
        </span>
      )}
    </span>
  );
}
