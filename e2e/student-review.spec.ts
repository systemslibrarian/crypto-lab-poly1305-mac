import { expect, test } from '@playwright/test';
import { scan } from './gate';

test('a failed fresh key request reports the failure and keeps the changed message locked', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');
  const generate = page.getByRole('button', { name: 'Generate New Key' });
  const compute = page.getByRole('button', { name: 'Compute MAC' });
  const message = page.getByRole('textbox', { name: 'Message to authenticate' });
  const status = page.locator('#message-key-status');
  const keyDisplay = page.locator('#key-display');
  const firstKey = await keyDisplay.textContent();
  await compute.press('Enter');
  await message.fill('A different library message');
  await expect(compute).toBeDisabled();
  await page.evaluate(() => {
    const original = Crypto.prototype.getRandomValues;
    Crypto.prototype.getRandomValues = function () {
      Crypto.prototype.getRandomValues = original;
      throw new Error('Classroom randomness unavailable');
    };
  });
  await generate.press('Enter');
  await expect(generate).toBeFocused();
  await expect(status).toContainText('A new key could not be generated');
  expect(await keyDisplay.textContent()).toBe(firstKey);
  await expect(compute).toBeDisabled();
  await generate.press('Enter');
  await expect(status).toContainText('Ready to authenticate one message with this key');
  expect(await keyDisplay.textContent()).not.toBe(firstKey);
  await expect(compute).toBeEnabled();
  await scan(page, 'ordinary key regeneration retry');
});

test('the reuse lesson makes nonce uniqueness a condition for one-time keys', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('.');
  const explanation = page.getByText('How the forgery works (the algebra)', { exact: true });
  await explanation.press('Enter');
  const note = page.locator('#reuse-aead-nonce');
  await expect(note).toBeVisible();
  await expect(note).toContainText('different nonce for every encryption under the same key');
  await expect(note).toContainText('repeats the Poly1305 key and violates the one-time authentication guarantee');
  await expect(note.getByRole('link', { name: 'RFC 8439 §2.6' }))
    .toHaveAttribute('href', 'https://www.rfc-editor.org/rfc/rfc8439.html#section-2.6');
  await scan(page, 'the nonce allocation note in the reuse disclosure');
});

test('the Poly1305 reference separates one-time key allocation from protocol checks', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.emulateMedia({ colorScheme: 'light' });
  await page.goto('.');
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
  const panel = page.getByRole('tabpanel', { name: 'What Poly1305 Is' });
  await expect(panel).toContainText('unique nonce for each encryption under the same key');
  await expect(panel).toContainText('verify the full authentication tag before accepting the plaintext');
  await expect(panel).toContainText('The surrounding protocol chooses the associated data and enforces replay protection');
  await expect(panel).toContainText('A valid tag can also accompany a message the recipient has already accepted');
  await expect(panel.getByRole('link', { name: 'RFC 5116 §1.2' }))
    .toHaveAttribute('href', 'https://www.rfc-editor.org/rfc/rfc5116.html#section-1.2');
  await expect(panel.getByRole('link', { name: 'RFC 8439 §2.8' }))
    .toHaveAttribute('href', 'https://www.rfc-editor.org/rfc/rfc8439.html#section-2.8');
  await scan(page, 'Poly1305 reference and protocol responsibilities');
});

test('student review: pending, current and edited tags have accessible feedback', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.addInitScript(() => {
    Object.defineProperty(navigator, 'clipboard', {
      value: {
        writeText: async (value: string) => {
          if (value.length === 64) throw new Error('Clipboard unavailable');
          document.body.dataset.copied = value;
        },
      },
    });
  });
  await page.goto('./');
  const copy = page.getByRole('button', { name: 'Copy tag' });
  const computedStatus = page.getByRole('status').and(page.locator('#message-key-status'));
  const tagHex = page.locator('#tag-hex-display');
  await expect(copy).toBeDisabled();
  await expect(tagHex).toHaveText('Awaiting MAC');
  await expect(tagHex.and(page.getByRole('status'))).toHaveCount(0);
  await expect(computedStatus).toHaveText('Ready to authenticate one message with this key.');
  await scan(page, 'pending at 390px');

  const copyKey = page.getByRole('button', { name: 'Copy key' });
  const keyStatus = page.getByRole('status').and(page.locator('#copy-key-status'));
  await copyKey.click();
  await expect(keyStatus).toHaveText('Could not copy key to clipboard.');
  await expect(keyStatus).toBeInViewport();
  await expect(copyKey).toHaveText('Copy');

  await page.locator('#message-input').fill('');
  await page.locator('#compute-mac-button').press('Enter');
  const key = (await page.locator('#key-display').textContent())!.trim();
  await expect(tagHex).toHaveText(key.slice(32));
  await expect(computedStatus).toHaveText('Tag computed. This key is reserved for these message bytes.');
  await copy.click();
  await expect(page.locator('body')).toHaveAttribute('data-copied', key.slice(32));
  await expect(copy).toHaveText('Copy');
  const tagStatus = page.getByRole('status').and(page.locator('#copy-tag-status'));
  await expect(tagStatus).toHaveText('Tag copied to clipboard.');
  await expect(tagStatus).toBeInViewport();
  await scan(page, 'current at 390px');

  await page.locator('#message-input').fill('e\u0301');
  await expect(tagHex).toHaveText('Awaiting MAC');
  await expect(computedStatus).toHaveText('Generate a new key before authenticating these changed message bytes.');
  await expect(copy).toBeDisabled();
  await expect(tagStatus).toBeEmpty();
  await expect(page.locator('#compute-mac-button')).toBeDisabled();
  await scan(page, 'fresh key required at 390px');
});

test('the playground retires any key used in the classroom reuse exercise', async ({ page }) => {
  await page.goto('./');
  const compute = page.getByRole('button', { name: 'Compute MAC' });
  const copy = page.getByRole('button', { name: 'Copy tag' });
  const message = page.getByRole('textbox', { name: 'Message to authenticate' });
  await message.fill('ordinary class example');
  await compute.click();
  await expect(copy).toBeEnabled();

  await page.locator('#compute-reuse-button').click();
  await expect(page.locator('#message-key-status')).toHaveText(
    'Generate a new key. The classroom reuse exercise used this key.',
  );
  await expect(page.locator('#tag-hex-display')).toHaveText('Awaiting MAC');
  await expect(compute).toBeDisabled();
  await expect(copy).toBeDisabled();
  await message.fill('different class example');
  await expect(compute).toBeDisabled();
  await scan(page, 'playground refuses a key used in the classroom reuse exercise');

  await page.getByRole('button', { name: 'Generate New Key' }).click();
  await expect(compute).toBeEnabled();
  await compute.click();
  await expect(copy).toBeEnabled();
});

test('reuse panels distinguish pending outputs from a computed hexadecimal tag', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');
  for (const action of [
    async () => {},
    async () => { await page.locator('#reuse-message-one').fill('classroom sample'); },
    async () => { await page.getByRole('button', { name: 'Generate New Key' }).click(); },
  ]) {
    await action();
    await expect(page.locator('#reuse-tag-one')).toHaveText('Awaiting tag');
    await expect(page.locator('#reuse-tag-two')).toHaveText('Awaiting tag');
    await expect(page.locator('#forge-tag-hex')).toHaveText('Awaiting result');
    await expect(page.locator('#forge-button')).toBeDisabled();
  }
  await page.locator('#reuse-message-one').fill('');
  await expect(page.locator('#reuse-length-note')).toContainText('An empty input contributes zero blocks.');
  await page.locator('#reuse-message-one').fill('12345678901234567');
  await expect(page.locator('#reuse-length-note')).toContainText('The one-time-key requirement also applies to longer messages.');
  await scan(page, 'pending reuse outputs at 390px');
});

test('a late copy reports earlier tag or key data after the inputs change', async ({ page }) => {
  await page.addInitScript(() => {
    Object.defineProperty(navigator, 'clipboard', {
      value: {
        writeText: (value: string) => new Promise<void>(resolve => {
          document.body.dataset.pendingCopy = value;
          document.addEventListener('finish-copy', () => resolve(), { once: true });
        }),
      },
    });
  });
  await page.goto('./');
  const message = page.getByRole('textbox', { name: 'Message to authenticate' });
  const tagStatus = page.locator('#copy-tag-status');
  const keyStatus = page.locator('#copy-key-status');
  const finishCopy = () => page.evaluate(() => document.dispatchEvent(new Event('finish-copy')));

  await message.fill('class sample');
  await page.getByRole('button', { name: 'Compute MAC' }).click();
  const tag = (await page.locator('#tag-hex-display').textContent())!;
  await page.getByRole('button', { name: 'Copy tag' }).click();
  await expect(page.locator('body')).toHaveAttribute('data-pending-copy', tag);
  await message.fill('new class sample');
  await finishCopy();
  await expect(tagStatus).toHaveText('Earlier tag copied to clipboard. The displayed inputs changed.');
  await expect(page.getByRole('button', { name: 'Copy tag' })).toBeDisabled();

  const key = (await page.locator('#key-display').textContent())!;
  await page.getByRole('button', { name: 'Copy key' }).click();
  await expect(page.locator('body')).toHaveAttribute('data-pending-copy', key);
  await page.getByRole('button', { name: 'Generate New Key' }).click();
  await finishCopy();
  await expect(keyStatus).toHaveText('Earlier key copied to clipboard. The displayed inputs changed.');
});

test('clipboard writes keep the order of classroom copy requests', async ({ page }) => {
  await page.addInitScript(() => {
    Object.defineProperty(navigator, 'clipboard', {
      value: {
        writeText: (value: string) => new Promise<void>(resolve => {
          document.body.dataset.pendingCopy = value;
          document.addEventListener(`finish-copy:${value}`, () => {
            document.body.dataset.clipboardValue = value;
            resolve();
          }, { once: true });
        }),
      },
    });
  });
  await page.goto('./');
  const body = page.locator('body');
  const finishCopy = (value: string) => page.evaluate(
    text => document.dispatchEvent(new Event(`finish-copy:${text}`)),
    value,
  );

  await page.getByRole('textbox', { name: 'Message to authenticate' }).fill('class sample');
  await page.getByRole('button', { name: 'Compute MAC' }).click();
  const tag = (await page.locator('#tag-hex-display').textContent())!;
  await page.getByRole('button', { name: 'Copy tag' }).click();
  await expect(body).toHaveAttribute('data-pending-copy', tag);

  await page.getByRole('button', { name: 'Generate New Key' }).click();
  const key = (await page.locator('#key-display').textContent())!;
  const copyKey = page.getByRole('button', { name: 'Copy key' });
  await copyKey.press('Enter');
  await expect(copyKey).toBeFocused();
  await expect(body).toHaveAttribute('data-pending-copy', tag, { timeout: 500 });
  await finishCopy(tag);
  await expect(body).toHaveAttribute('data-pending-copy', key);
  await finishCopy(key);
  await expect(body).toHaveAttribute('data-clipboard-value', key);
  await expect(page.locator('#copy-key-status')).toHaveText('Key copied to clipboard.');
  await expect(page.locator('#copy-tag-status')).toContainText('Earlier tag copied');
});

test('fixed-length tag comparison is a source-level demonstration', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');
  const tab = page.getByRole('tab', { name: 'Constant-Time Verification' });
  await tab.press('Enter');
  await expect(tab).toBeFocused();
  const panel = page.getByRole('tabpanel', { name: 'Constant-Time Verification' });
  await expect(panel).toContainText('rejects a wrong-length tag before comparison');
  await expect(panel).toContainText('all 16 byte pairs');
  await expect(panel).toContainText('does not measure execution time');
  await expect(panel.getByRole('link', { name: 'RFC 8439 §4' })).toHaveAttribute(
    'href', 'https://www.rfc-editor.org/rfc/rfc8439.html#section-4',
  );
  await scan(page, 'fixed-length comparison at 390px');
});
