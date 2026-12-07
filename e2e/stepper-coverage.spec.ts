import { expect, test } from '@playwright/test';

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
  await expect(scope).toHaveText('Click Show Math to inspect the current message blocks.');
  await showMath.click();
  await expect(rows).toHaveCount(4);
  await expect(scope).toContainText('Showing the first 4 of 5 blocks.');
  await expect(scope).toContainText('The MAC uses all 5 blocks.');

  await input.fill('');
  await showMath.click();
  await expect(rows).toHaveCount(0);
  await expect(scope).toHaveText('The empty message has no blocks.');
  await expect(page.locator('#math-steps-body')).toContainText('tag equals the 16-byte pad');
});
