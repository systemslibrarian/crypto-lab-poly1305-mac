import './style.css';
import { mountExhibitStrip } from './exhibit-strip.ts';
import { mountPoly1305Challenge } from './student-challenge.ts';
import { mountApp } from './ui.ts';

mountApp(document.querySelector<HTMLDivElement>('#app')!);
mountExhibitStrip();

(function initThemeToggle() {
	const button = document.getElementById('theme-toggle') as HTMLButtonElement | null;
	if (!button) return;

	function apply(theme: string): void {
		document.documentElement.setAttribute('data-theme', theme);
		localStorage.setItem('theme', theme);
		const isDark = theme === 'dark';
		const label = isDark ? 'Switch to light mode' : 'Switch to dark mode';
		button!.textContent = isDark ? '🌙' : '☀️';
		button!.setAttribute('aria-label', label);
		button!.setAttribute('title', label);
		button!.setAttribute('aria-pressed', String(isDark));
	}

	const current = document.documentElement.getAttribute('data-theme') ?? 'dark';
	apply(current);

	button.addEventListener('click', () => {
		const next = document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
		apply(next);
	});
})();

const challenge = document.getElementById('challenge');
if (challenge) {
	mountPoly1305Challenge(challenge);

	// Earlier Challenge links in the Crypto Lab catalog used these two names.
	const openOldLinks = (): void => {
		if (location.hash !== '#student-adversary' && location.hash !== '#attack-challenge') return;
		history.replaceState(null, '', `${location.pathname}${location.search}#challenge`);
		challenge.scrollIntoView({ block: 'start' });
	};
	openOldLinks();
	window.addEventListener('hashchange', openOldLinks);
}
