import type { CSSProperties } from 'react';
import { NavLink, useMatch } from 'react-router-dom';

// All glyphs use the same 24-unit stroke grid and inherit the control's color.
const paths = {
  radar: 'M21 12a9 9 0 1 1-9-9m5 9a5 5 0 1 1-5-5m0 5 8-8M13 12a1 1 0 1 1-2 0 1 1 0 1 1 2 0',
  dashboard: 'M3 3h7v10H3zM14 3h7v6h-7zM3 17h7v4H3zM14 13h7v8h-7z',
  history: 'M3 11a9 9 0 1 1 2 7M3 5v6h6m3-4v5l3 2',
  plus: 'M5 12h14M12 5v14',
  upload: 'M12 15V3m-5 5 5-5 5 5M4 14v5q0 2 2 2h12q2 0 2-2v-5',
  archive: 'M3 4h18v5H3zM5 9v11h14V9m-9 5h4',
  sensor: 'M10 11a2 2 0 1 1 4 0 2 2 0 1 1-4 0M7.5 6.5a6.4 6.4 0 0 0 0 9m9 0a6.4 6.4 0 0 0 0-9M5 4a10 10 0 0 0 0 14m14 0a10 10 0 0 0 0-14M12 13v8',
  network: 'M9 3h6v5H9zM3 16h6v5H3zM15 16h6v5h-6zM12 8v4M6 16v-4h12v4',
  enroll: 'M3 4h12v7H3zM3 15h6v5H3zM17 13v8m-4-4h8',
  activity: 'M2 12h4l4-9 4 18 4-9h4',
  shield: 'M12 2 4 5v6q0 7 8 11 8-4 8-11V5zM8.5 12l2.5 2.5 5-5',
  settings: 'M3 7h4m4 0h10M3 17h10m4 0h4M7 4h4v6H7zM13 14h4v6h-4z',
  user: 'M16 7a4 4 0 1 1-8 0 4 4 0 1 1 8 0M4 21a8 7 0 0 1 16 0',
  users: 'M13 7a4 4 0 1 1-8 0 4 4 0 1 1 8 0M2 20a7 6 0 0 1 14 0M17 4a4 4 0 0 1 0 7m1 4a6 6 0 0 1 4 5',
  audit: 'M6 3h12v18H6zM10 8h4m-4 4h4m-4 4h2',
  clock: 'M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0M12 7v5l3 2',
  logout: 'M10 3H4v18h6m-1-9h12m-5-5 5 5-5 5',
  sidebar: 'M3 4h18v16H3zM9 4v16m7-11-3 3 3 3',
  menu: 'M3 6h18M3 12h18M3 18h18',
  close: 'M5 5l14 14M5 19 19 5',
} as const;

type IconName = keyof typeof paths;
export function Icon({ name }: { name: IconName }) {
  return <svg className="console-icon" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round"><path d={paths[name]}/></svg>;
}

export function Wordmark() {
  return <><span className="brand-mark"><Icon name="radar"/></span><span className="brand-name">C2<span>Hunter</span></span></>;
}

// Let the link paint its glyph without adding nodes to large result pages.
function linkMask(icon: IconName) {
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="black" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="${paths[icon]}"/></svg>`;
  return { '--link-icon': `url("data:image/svg+xml,${encodeURIComponent(svg)}")` } as CSSProperties;
}

export function ConsoleLink({ to, icon, children, end }: { to: string; icon: IconName; children: string; end?: boolean }) {
  // Unlike NavLink's end check, an exact route match allows trailing slashes.
  const exactMatch = useMatch(to);
  return <NavLink to={to} end={end && !exactMatch} title={children} aria-label={children} style={linkMask(icon)}>{children}</NavLink>;
}
