import { expect, test } from '@playwright/test';
import { scan } from './gate';

test('the stepper distinguishes the unreduced product from the RFC vector accumulator', async ({ page }) => {
  await page.addInitScript(() => {
    const original = crypto.getRandomValues.bind(crypto);
    const fixture = '85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b';
    crypto.getRandomValues = ((view: Uint8Array) => {
      if (!(view instanceof Uint8Array) || view.length !== 32) return original(view);
      view.set(fixture.match(/../g)!.map(byte => Number.parseInt(byte, 16)));
      return view;
    }) as typeof crypto.getRandomValues;
  });
  await page.goto('.');
  await page.locator('#message-input').fill('Cryptographic Forum Research Group');
  await page.getByRole('button', { name: 'Show Math' }).click();
  const explanation = page.locator('article').filter({ has: page.getByRole('heading', { name: 'Prime Field' }) });
  await expect(explanation).toContainText('sum and product before reduction');
  await expect(explanation).toContainText('last column reduces the product');
  const cells = page.locator('#math-steps-body .math-row').first().getByRole('cell');
  await expect(cells.nth(5)).toHaveText('5208655471363023225716264188959348575439930534694391722407972686897918402255');
  await expect(cells.nth(6)).toHaveText('947139678672626127302815011309577077756');
  await page.getByRole('button', { name: 'Compute MAC' }).click();
  await expect(page.locator('#tag-hex-display')).toHaveText('A8061DC1305136C6C22B8BAF0C0127A9');
});

test('the stepper labels a UTF-8 prefix and retires its coverage on edits', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('.');
  const input = page.locator('#message-input');
  const showMath = page.getByRole('button', { name: 'Show Math' });
  const scope = page.locator('#math-step-scope');
  const rows = page.locator('#math-steps-body .math-row');

  await input.fill('x'.repeat(64));
  await showMath.click();
  await expect(rows).toHaveCount(4);
  await expect(scope).toHaveText('Showing all 4 blocks. The last row gives the final accumulator.');

  await input.fill('x'.repeat(63) + 'é');
  await expect(rows).toHaveCount(0);
  await expect(scope).toHaveText('Generate a fresh key to inspect these message blocks.');
  await expect(showMath).toBeDisabled();
  await page.locator('#generate-key-button').click();
  await showMath.click();
  await expect(rows).toHaveCount(4);
  await expect(scope).toContainText('Showing the first 4 of 5 blocks.');
  await expect(scope).toContainText('The MAC uses all 5 blocks.');

  await input.fill('');
  await page.locator('#generate-key-button').click();
  await showMath.click();
  await expect(rows).toHaveCount(0);
  await expect(scope).toHaveText('The empty message has no blocks.');
  await expect(page.locator('#math-steps-body')).toContainText('tag equals the 16-byte pad');
});

test('showing keyed math reserves the key for the current message bytes', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('.');
  const input = page.locator('#message-input');
  const show = page.getByRole('button', { name: 'Show Math' });
  const compute = page.getByRole('button', { name: 'Compute MAC' });
  const status = page.locator('#message-key-status');
  const tag = page.locator('#tag-hex-display');

  await input.fill('one classroom message');
  await show.click();
  await expect(tag).toHaveText('Awaiting MAC');
  await expect(status).toContainText('reserved for these message bytes');
  await input.fill('different classroom message');
  await expect(page.locator('#math-steps-body .math-row')).toHaveCount(0);
  await expect(status).toContainText('Generate a new key');
  await expect(show).toBeDisabled();
  await expect(compute).toBeDisabled();

  await input.fill('one classroom message');
  await expect(show).toBeEnabled();
  await expect(compute).toBeEnabled();
  await compute.click();
  await expect(tag).toHaveText(/^[0-9A-F]{32}$/);

  await input.fill('different classroom message');
  await page.locator('#generate-key-button').click();
  await expect(compute).toBeEnabled();
  await expect(show).toBeEnabled();
});

test('the stepper displays the final tag only for a complete current calculation', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.addInitScript(() => {
    const original = crypto.getRandomValues.bind(crypto);
    const fixture = '85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b';
    crypto.getRandomValues = ((view: Uint8Array) => {
      if (!(view instanceof Uint8Array) || view.length !== 32) return original(view);
      view.set(fixture.match(/../g)!.map(byte => Number.parseInt(byte, 16)));
      return view;
    }) as typeof crypto.getRandomValues;
  });
  await page.goto('.');
  const input = page.getByRole('textbox', { name: 'Message to authenticate' });
  const show = page.getByRole('button', { name: 'Show Math' });
  const final = page.locator('#math-final');
  const generate = page.getByRole('button', { name: 'Generate New Key' });

  await input.fill('Cryptographic Forum Research Group');
  await show.press('Enter');
  await expect(final).toContainText('A8061DC1305136C6C22B8BAF0C0127A9');
  await expect(final).toContainText('mod 2¹²⁸');
  await scan(page, 'the worked final tag at 390px');
  await expect(page.locator('#tag-hex-display')).toHaveText('Awaiting MAC');
  await page.getByRole('button', { name: 'Compute MAC' }).click();
  await expect(page.locator('#tag-hex-display')).toHaveText('A8061DC1305136C6C22B8BAF0C0127A9');

  await input.fill('');
  await expect(final).toBeEmpty();
  await generate.click();
  await show.click();
  await expect(final).toContainText('0103808AFB0DB2FD4ABFF6AF4149F51B');

  await input.fill('x'.repeat(63) + 'é');
  await generate.click();
  await show.click();
  await expect(page.locator('#math-step-scope')).toContainText('first 4 of 5 blocks');
  await expect(final).toBeEmpty();
});
