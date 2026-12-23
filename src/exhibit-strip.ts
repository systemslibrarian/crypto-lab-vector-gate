/**
 * The exhibit strip: one jump link per exhibit, numbered 01 to 08, Challenge last.
 *
 * Every exhibit on this page is a section of one long page, so the links are plain
 * in-page anchors and the browser does the scrolling (the page's scroll padding keeps
 * each target clear of the sticky top bar). This module only marks the link of the
 * exhibit being read with aria-current="true": the exhibit whose top most recently
 * passed the line where a followed link lands it, just under the top bar.
 */

const linksOf = (strip: HTMLElement): HTMLAnchorElement[] =>
  Array.from(strip.querySelectorAll<HTMLAnchorElement>('a.exhibit-strip-item[href^="#"]'));

const targetOf = (hash: string): HTMLElement | null =>
  hash.length > 1 ? document.getElementById(decodeURIComponent(hash.slice(1))) : null;

export function mountExhibitStrip(): void {
  const strip = document.querySelector<HTMLElement>('nav.exhibit-strip');
  if (!strip) return;
  const links = linksOf(strip);
  if (links.length === 0) return;

  const update = (): void => {
    // A followed link lands its target at the page's scroll padding, a little below the bar.
    const bar = document.querySelector<HTMLElement>('.cl-topbar');
    const padding = parseFloat(getComputedStyle(document.documentElement).scrollPaddingTop) || 0;
    const line = Math.max((bar ? bar.getBoundingClientRect().bottom : 0) + 24, padding) + 8;
    let current: HTMLAnchorElement | null = null;
    let currentTop = -Infinity;
    for (const link of links) {
      const target = targetOf(link.hash);
      if (!target) continue;
      const top = target.getBoundingClientRect().top;
      if (top <= line && top > currentTop) {
        current = link;
        currentTop = top;
      }
    }
    for (const link of links) {
      if (link === current) link.setAttribute('aria-current', 'true');
      else link.removeAttribute('aria-current');
    }
  };

  // Browsers fire scroll at most once per frame, so update needs no throttle.
  window.addEventListener('scroll', update, { passive: true });
  window.addEventListener('resize', update);
  window.addEventListener('hashchange', update);
  update();
}

/**
 * The exhibits fill in after the first computation, which moves every section below them.
 * A page opened with an exhibit in its URL is brought back to that exhibit once they have.
 * (The Challenge panel does the same for #challenge when it is mounted.)
 */
export function landOnExhibitHash(): void {
  const strip = document.querySelector<HTMLElement>('nav.exhibit-strip');
  if (!strip || location.hash === '#challenge') return;
  const link = linksOf(strip).find((candidate) => candidate.hash === location.hash);
  const target = link ? targetOf(link.hash) : null;
  if (target) target.scrollIntoView({ block: 'start' });
}
