/**
 * main.ts — Entry point for crypto-lab-bcrypt-forge.
 * Initializes theme toggle, panel navigation, and all six exhibits.
 */

import {
  initExhibit1,
  initExhibit2,
  initExhibit3,
  initExhibit4,
  initExhibit5,
  initExhibit6,
} from './exhibits.ts';
import 'crypto-lab-hidden-bit/experiments/style.css';
import { mountCrackChallenge } from './student-challenge.ts';

// ─── Announcement helper ──────────────────────────────────────────

function announce(message: string): void {
  const el = document.getElementById('aria-announcer');
  if (el) {
    el.textContent = '';
    requestAnimationFrame(() => { el.textContent = message; });
  }
}

// ─── Theme toggle ─────────────────────────────────────────────────

function initThemeToggle(): void {
  const btn = document.getElementById('theme-toggle') as HTMLButtonElement | null;
  if (!btn) return;

  const current = document.documentElement.getAttribute('data-theme') ?? 'dark';
  syncToggleButton(btn, current === 'dark');

  btn.addEventListener('click', () => {
    const nowDark = document.documentElement.getAttribute('data-theme') === 'dark';
    const next = nowDark ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', next);
    localStorage.setItem('theme', next);
    syncToggleButton(btn, !nowDark);
  });
}

function syncToggleButton(btn: HTMLButtonElement, dark: boolean): void {
  btn.textContent = dark ? '\u{1F319}' : '\u{2600}\u{FE0F}';
  btn.setAttribute('aria-label', dark ? 'Switch to light mode' : 'Switch to dark mode');
}

// ─── Panel navigation ─────────────────────────────────────────────

/**
 * A pointer click on a cell of the exhibit strip brings the top of the panel it opened to just
 * under the sticky top bar. Keyboard activation (Enter or Space, a click with `detail` 0) and the
 * arrow keys do not scroll, so the focused tab stays in view.
 */
function showPanelTop(panel: HTMLElement | undefined): void {
  if (!panel) return;
  const bar = document.querySelector<HTMLElement>('.cl-topbar')?.offsetHeight ?? 0;
  window.scrollTo({ top: Math.max(0, panel.getBoundingClientRect().top + window.scrollY - bar - 12) });
}

function initPanelNav(onChoose: (index: number) => void = () => {}): (index: number) => void {
  const tabs = document.querySelectorAll<HTMLButtonElement>('.panel-tab');
  const panels = document.querySelectorAll<HTMLElement>('.panel');

  function activateTab(index: number): void {
    tabs.forEach((tab, i) => {
      const active = i === index;
      tab.setAttribute('aria-selected', active ? 'true' : 'false');
      tab.setAttribute('tabindex', active ? '0' : '-1');
    });
    panels.forEach((panel, i) => {
      panel.hidden = i !== index;
      if (i === index) panel.setAttribute('tabindex', '-1');
    });
    announce(`Panel ${index + 1}: ${tabs[index]?.querySelector('.panel-tab__label')?.textContent ?? ''}`);
  }

  tabs.forEach((tab, i) => {
    tab.addEventListener('click', (e) => {
      activateTab(i);
      onChoose(i);
      if (e.detail > 0) showPanelTop(panels[i]);
    });
    tab.addEventListener('keydown', (e) => {
      let next = i;
      if (e.key === 'ArrowRight') next = (i + 1) % tabs.length;
      else if (e.key === 'ArrowLeft') next = (i - 1 + tabs.length) % tabs.length;
      else if (e.key === 'Home') next = 0;
      else if (e.key === 'End') next = tabs.length - 1;
      else return;
      e.preventDefault();
      activateTab(next);
      onChoose(next);
      tabs[next]?.focus();
    });
  });
  return activateTab;
}

// ─── Init ─────────────────────────────────────────────────────────

document.addEventListener('DOMContentLoaded', () => {
  initThemeToggle();
  initExhibit1();
  initExhibit2();
  initExhibit3();
  initExhibit4();
  initExhibit5();
  initExhibit6();
  const hero = document.querySelector('.cl-hero');
  const callout = document.createElement('p');
  callout.className = 'challenge-callout';
  callout.innerHTML = '<a href="#challenge">🎯 Challenge — write your own attack in Python and measure it →</a>';
  hero?.insertAdjacentElement('afterend', callout);

  const host = document.getElementById('challenge-host');
  if (!host) throw new Error('Challenge host is missing.');
  mountCrackChallenge(host);

  const challengeHashes = new Set(['#challenge', '#attack-challenge', '#student-adversary']);
  const CHALLENGE_TAB = 6;
  // A tab chosen by hand keeps the address in step: the Challenge tab sets #challenge, any
  // other tab removes it. Otherwise the callout link would not fire hashchange a second time.
  const activateTab = initPanelNav((index) => {
    const challengeHash = challengeHashes.has(location.hash) || location.hash.startsWith('#share=');
    if (index === CHALLENGE_TAB && location.hash !== '#challenge') history.replaceState(null, '', '#challenge');
    else if (index !== CHALLENGE_TAB && challengeHash) history.replaceState(null, '', location.pathname + location.search);
  });
  const activateChallengeHash = (): void => {
    const sharedProgram = location.hash.startsWith('#share=');
    if (!sharedProgram && !challengeHashes.has(location.hash)) return;
    activateTab(CHALLENGE_TAB);
    if (!sharedProgram && location.hash !== '#challenge') history.replaceState(null, '', '#challenge');
    requestAnimationFrame(() => document.getElementById('challenge')?.scrollIntoView({ block: 'start' }));
  };
  activateChallengeHash();
  window.addEventListener('hashchange', activateChallengeHash);
});
