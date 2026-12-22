import { readFileSync } from 'node:fs';
import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';

const program = (path: string): string =>
  readFileSync(new URL(`../python/${path}`, import.meta.url), 'utf8');

/* ---------- This lab ---------- */

const LAB = {
  kind: 'Forge',
  level: 'Advanced',
  kit: 'poly1305-mac-python-kit.zip',
  reading: '#further-reading',
  readingItems: 4,
  define: 'def forge(oracle) -> tuple[bytes, bytes]:',
  /** Programs that break a rule of the game, and words the error must contain. */
  misuse: [
    { body: 'return oracle.info("please")["tag_1"]', says: /nothing between the parentheses/ },
    { body: 'return [oracle.info() for _ in range(9)][0]["tag_1"]', says: /at most 8 calls/ },
    { body: 'return oracle.info()["tag_1"]', says: /returned one bytes value/ },
    { body: 'return b"Pay Mallory $9999", bytes(16)', says: /1 to 16 bytes \(one block\), but it has 17 bytes/ },
    { body: 'return b"Pay Mallory $99", bytes(15)', says: /tag must be exactly 16 bytes, but it has 15 bytes/ },
    { body: 'return b"\\xff", bytes(16)', says: /must be text \(UTF-8\)/ },
    { body: 'return "Pay Mallory $99", bytes(16)', says: /tuple\[bytes, bytes\]/ },
  ],
};

const SOLUTION = program('solutions/reused_key.py');
const STARTER = program('starters/reused_key.py');

/** The solution with one line changed. A line that is no longer there stops the tests at once. */
function changed(line: string, replacement: string): string {
  if (SOLUTION.split(line).length !== 2) throw new Error(`the solution must contain this line once: ${line}`);
  return SOLUTION.replace(line, replacement);
}

/**
 * The control does not subtract the second tag, so s stays in the equation. A value of r then has
 * the clamped form with a chance below 2⁻²⁰ per game, and even then the tag is wrong. It wins none
 * of 10 games.
 */
const EXERCISES = [
  {
    id: 'poly1305-reused-key',
    starter: STARTER,
    solution: SOLUTION,
    control: changed('difference = t1 - t2\n', 'difference = t1\n'),
    controlSays: 'The receiver refused this tag',
  },
];

/**
 * In the second exercise each message has its own key. The worked program is the first solution,
 * unchanged, and it wins no game: the best possible chance is 2⁻¹⁰³ per game. The shared loop below
 * expects every listed solution to win, so this exercise has its own test here.
 */
const ONE_TIME = { id: 'poly1305-one-time-keys', starter: STARTER, program: SOLUTION };

/** This program ignores "mod 2**128" in the tag: it tries only the case in which nothing was lost. */
const SHORT = changed('for lost in range(-4, 5):', 'for lost in range(0, 1):');

test.describe('Python Challenge, this lab', () => {
  test.describe.configure({ timeout: 180_000 });

  test(`${ONE_TIME.id}: the first solution wins no game against one-time keys, and the panel says why`, async ({ page }) => {
    await page.goto('./#challenge');
    await page.locator('#student-exercise').selectOption(ONE_TIME.id);
    await expect(page.locator('#student-code')).toHaveValue(ONE_TIME.starter);
    expect(await wins(page, ONE_TIME.starter)).toBe(0);
    expect(await wins(page, ONE_TIME.program)).toBe(0);
    await expect(page.locator('#student-trial')).toContainText('The receiver refused this tag');
    await expect(page.locator('#student-trial')).toContainText('Message 2 was signed with a different key');
    await expect(page.locator('#student-output')).toContainText('No r fits.');
    await expect(page.locator('#student-success')).toHaveText(/^0/);
    // The explanation under the result fits this exercise: here the sender does not reuse a key.
    await expect(page.locator('#challenge')).toContainText('The expected result is 0%.');

    await page.locator('#student-worked summary').click();
    await expect(page.locator('#student-worked-code')).toHaveText(ONE_TIME.program);
    await expect(page.locator('#student-reference-values')).toHaveText('No fresh game is won: 0% success.');
  });

  test('a program that ignores the reduction modulo 2^128 wins some games and loses most of them', async ({ page }) => {
    await page.goto('./#challenge');
    let won = 0;
    for (let batch = 0; batch < 3; batch += 1) won += await wins(page, SHORT, 20);
    // It wins 11 of 48 games on average: 13.75 of 60, standard deviation 3.3. The chance of no win
    // at all is (37/48)^60 = 1.6e-7, and the chance of more than 40 wins is far below that.
    test.info().annotations.push({ type: 'short program', description: `${won} of 60 games won` });
    expect(won).toBeGreaterThanOrEqual(1);
    expect(won).toBeLessThanOrEqual(40);
  });

  test('a program written for the first exercise stays in the editor when the second one is chosen', async ({ page }) => {
    await page.goto('./#challenge');
    await page.locator('#student-code').fill(`${SOLUTION}\n# my version\n`);
    await page.locator('#student-exercise').selectOption(ONE_TIME.id);
    await expect(page.locator('#student-code')).toHaveValue(`${SOLUTION}\n# my version\n`);
  });

  test('a link to the panel puts its heading below the sticky top bar', async ({ page }) => {
    await page.goto('.');
    await page.locator('.challenge-callout a').click();
    await expect.poll(() => page.evaluate(() =>
      document.querySelector('#challenge')!.getBoundingClientRect().top
        - document.querySelector('.cl-topbar')!.getBoundingClientRect().bottom)).toBeGreaterThanOrEqual(0);
    await expect(page.locator('#challenge h2').first()).toBeInViewport();
  });
});

/* ---------- The same in every lab ---------- */

const FIRST = EXERCISES[0]!;
const RUNTIME = { timeout: 120_000 };

/** Start a run and wait for that run, not an earlier one, to finish. */
async function run(page: Page, source: string, trials = 10): Promise<string> {
  const state = page.locator('#student-state');
  const previous = await state.getAttribute('data-run-id');
  await page.locator('#student-code').fill(source);
  await page.locator('#student-trials').fill(String(trials));
  await page.locator('#student-run').click();
  await expect(state).not.toHaveAttribute('data-run-id', previous ?? '', RUNTIME);
  await expect(state).toHaveAttribute('data-state', /^(complete|error)$/, RUNTIME);
  return (await state.getAttribute('data-state'))!;
}

async function wins(page: Page, source: string, trials = 10): Promise<number> {
  const state = await run(page, source, trials);
  expect(state, await page.locator('#student-state').innerText()).toBe('complete');
  await expect(page.locator('#student-completed')).toHaveText(String(trials));
  return Number(await page.locator('#student-wins').textContent());
}

async function expectError(page: Page, source: string, says: string | RegExp): Promise<void> {
  expect(await run(page, source)).toBe('error');
  await expect(page.locator('#student-state')).toContainText(says);
  await expect(page.locator('#student-wins')).toHaveText('0');
}

test.describe('Python Challenge', () => {
  test.describe.configure({ timeout: 180_000 });

  test('the panel has the shared layout and loads no Python before the first run', async ({ page }) => {
    const runtimeRequests: string[] = [];
    page.on('request', (request) => {
      if (request.url().includes('/pyodide/')) runtimeRequests.push(request.url());
    });
    await page.goto('.');
    await expect(page.locator('.cl-hero + .challenge-callout a')).toHaveText(
      '🎯 Challenge — write your own attack in Python and measure it →',
    );
    await page.locator('.challenge-callout a').click();
    await expect(page).toHaveURL(/#challenge$/);
    await expect(page.locator('#challenge h2').first()).toHaveText('Challenge');
    await expect(page.locator('#challenge h2').first()).toBeInViewport();
    await expect(page.locator('.challenge-kind')).toHaveText(LAB.kind);
    await expect(page.locator('.challenge-level')).toHaveText(LAB.level);
    // The panel stands after every exhibit and before the page's footer and its reading list.
    expect(await page.evaluate((reading) => {
      const panel = document.querySelector('#challenge')!;
      const before = (selector: string) =>
        Boolean(panel.compareDocumentPosition(document.querySelector(selector)!) & Node.DOCUMENT_POSITION_FOLLOWING);
      return { count: document.querySelectorAll('#challenge').length, footer: before('footer'), reading: before(reading) };
    }, LAB.reading)).toEqual({ count: 1, footer: true, reading: true });
    // The reading list keeps every entry that it had. Later additions are welcome.
    expect(await page.locator(`${LAB.reading} li`).count()).toBeGreaterThanOrEqual(LAB.readingItems);
    await expect(page.locator('#challenge')).toHaveAttribute('data-runner-release', '2026.12.10.1');
    await expect(page.locator('#challenge')).toHaveAttribute('data-pyodide-version', '314.0.8');
    expect(
      await page.locator('[data-challenge-part]').evaluateAll((nodes) =>
        nodes.map((node) => (node as HTMLElement).dataset.challengePart),
      ),
    ).toEqual(['title', 'goal', 'intro', 'reference', 'editor', 'execution', 'results', 'solution', 'share', 'kit']);

    for (const exercise of EXERCISES) {
      if (EXERCISES.length > 1) await page.locator('#student-exercise').selectOption(exercise.id);
      await expect(page.locator('#student-code')).toHaveValue(exercise.starter);
      expect(exercise.starter).toContain(LAB.define);
    }
    const kit = page.locator('#student-python-kit a');
    await expect(kit).toHaveAttribute('href', LAB.kit);
    const file = await page.request.get(new URL(LAB.kit, page.url()).href);
    expect(file.status()).toBe(200);
    expect((await file.body()).subarray(0, 2).toString()).toBe('PK');
    expect(runtimeRequests).toEqual([]);
  });

  test('earlier Challenge links open the same panel', async ({ page }) => {
    for (const anchor of ['student-adversary', 'attack-challenge']) {
      await page.goto(`./#${anchor}`);
      await expect(page).toHaveURL(/#challenge$/);
      await expect(page.locator('#challenge h2').first()).toBeInViewport();
    }
    await page.evaluate(() => { location.hash = '#attack-challenge'; });
    await expect(page).toHaveURL(/#challenge$/);
  });

  for (const exercise of EXERCISES) {
    test(`${exercise.id}: the solution wins every game, the starter and the control win none`, async ({ page }) => {
      await page.goto('./#challenge');
      if (EXERCISES.length > 1) await page.locator('#student-exercise').selectOption(exercise.id);
      expect(await wins(page, exercise.starter)).toBe(0);
      expect(await wins(page, exercise.control)).toBe(0);
      await expect(page.locator('#student-trial')).toContainText(exercise.controlSays);
      expect(await wins(page, exercise.solution)).toBe(10);
      await expect(page.locator('#student-success')).toHaveText(/100/);

      // The solution on the page is the program that was just measured.
      await page.locator('#student-worked summary').click();
      await expect(page.locator('#student-worked-code')).toHaveText(exercise.solution);
      await page.locator('#student-load-worked').click();
      await expect(page.locator('#student-code')).toHaveValue(exercise.solution);
    });
  }

  test('a result stays until the program really changes, and every run is new', async ({ page }) => {
    await page.goto('./#challenge');
    const state = page.locator('#student-state');
    expect(await wins(page, FIRST.solution)).toBe(10);
    const first = (await state.getAttribute('data-run-id'))!;
    await page.locator('#student-code').dispatchEvent('input');
    await page.locator('#student-trials').dispatchEvent('input');
    await expect(state).toHaveAttribute('data-state', 'complete');
    await expect(state).toHaveAttribute('data-run-id', first);

    await page.locator('#student-code').fill(`${FIRST.solution}\n# a real change\n`);
    await expect(state).toHaveAttribute('data-state', 'retired');
    await expect(state).toContainText('Run again');

    await page.locator('#student-run').click();
    await expect(state).not.toHaveAttribute('data-run-id', first);
    const second = (await state.getAttribute('data-run-id'))!;
    await page.locator('#student-run').dispatchEvent('click');
    await expect(state).toHaveAttribute('data-state', 'complete', RUNTIME);
    await expect(state).toHaveAttribute('data-run-id', second);
  });

  test('breaking a rule of the game is an error, never a win, and the next run is clean', async ({ page }) => {
    await page.goto('./#challenge');
    for (const { body, says } of LAB.misuse) {
      await expectError(page, `${LAB.define}\n    ${body}\n`, says);
    }
    expect(await wins(page, FIRST.solution)).toBe(10);
  });

  test('exceptions, missing answers and endless loops are named, and the next run is clean', async ({ page }) => {
    await page.goto('./#challenge');
    await expectError(page, `${LAB.define}\n    raise RuntimeError("student marker")\n`, 'student marker');
    await expectError(page, `${LAB.define}\n    pass\n`, 'finished without returning anything');
    await expectError(page, `${LAB.define}\n    while True:\n        pass\n`, 'exceeded its 4000 ms time limit');
    expect(await wins(page, FIRST.solution)).toBe(10);
  });

  test('when Python cannot load, the page says so and still offers the kit', async ({ page }) => {
    await page.route('**/pyodide/**', (route) => route.abort());
    await page.goto('./#challenge');
    await expectError(page, FIRST.solution, 'Python could not be loaded');
    await expect(page.locator('#student-python-kit a')).toBeVisible();
  });

  test('shared links carry the program without running it, and bad links are refused', async ({ page, context }) => {
    await page.goto('./#challenge');
    await page.locator('#student-code').fill(FIRST.control);
    await page.locator('#student-share').click();
    const link = await page.locator('#student-share-link').evaluate((node) =>
      (node as HTMLInputElement).value || (node as HTMLAnchorElement).href || node.textContent || '',
    );
    expect(link).toContain('#share=');

    await page.locator('#student-code').fill(`# ${'x'.repeat(9000)}\n${FIRST.control}`);
    await page.locator('#student-share').click();
    await expect(page.locator('#student-share-status')).toContainText('too long to share as a link');
    await expect(page.locator('#student-share-link')).toBeHidden();

    for (const [url, opened] of [[link, true], [`${page.url().split('#')[0]}#share=not-really-base64!!`, false]] as const) {
      const other = await context.newPage();
      const requested: string[] = [];
      other.on('request', (request) => requested.push(request.url()));
      await other.goto(url);
      if (opened) await expect(other.locator('#student-code')).toHaveValue(FIRST.control);
      else await expect(other.locator('#student-share-status')).toContainText('damaged');
      await expect(other.locator('#student-completed')).toHaveText('0');
      expect(requested.some((request) => request.includes('/pyodide/'))).toBe(false);
      await other.close();
    }
  });

  for (const [name, width] of [['desktop', 1280], ['phone', 380], ['small phone', 320]] as const) {
    test(`the finished panel passes axe and fits a ${name} screen`, async ({ page }) => {
      await page.setViewportSize({ width, height: 900 });
      await page.goto('./#challenge');
      expect(await wins(page, FIRST.solution)).toBe(10);
      await page.locator('#student-worked summary').click();
      const results = await new AxeBuilder({ page }).include('#challenge').include(LAB.reading).analyze();
      expect(results.violations).toEqual([]);
      const tooWide = await page.locator(`#challenge, ${LAB.reading}`).evaluateAll((nodes) =>
        nodes.filter((node) => node.scrollWidth > node.clientWidth + 1).map((node) => node.id),
      );
      expect(tooWide).toEqual([]);
      expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)).toBeLessThanOrEqual(0);
    });
  }
});
