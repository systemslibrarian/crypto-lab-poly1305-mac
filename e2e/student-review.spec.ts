import { expect, test } from '@playwright/test';
import { scan } from './gate';

test('student review: pending, current and edited tags have accessible feedback', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.addInitScript(() => {
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText: async (value: string) => { document.body.dataset.copied = value; } },
    });
  });
  await page.goto('./');
  const copy = page.getByRole('button', { name: 'Copy tag' });
  await expect(copy).toBeDisabled();
  await expect(page.locator('#tag-hex-display')).toHaveText('Awaiting MAC');
  await scan(page, 'pending at 390px');

  await page.locator('#message-input').fill('');
  await page.locator('#compute-mac-button').click();
  const key = (await page.locator('#key-display').textContent())!.trim();
  await expect(page.locator('#tag-hex-display')).toHaveText(key.slice(32));
  await copy.click();
  await expect(page.locator('body')).toHaveAttribute('data-copied', key.slice(32));
  await expect(copy).toHaveText('Copy');
  await expect(page.locator('#copy-announcer')).toHaveText('Tag copied to clipboard.');
  await scan(page, 'current at 390px');

  await page.locator('#message-input').fill('e\u0301');
  await expect(page.locator('#tag-hex-display')).toHaveText('Awaiting MAC');
  await expect(copy).toBeDisabled();
  await expect(page.locator('#compute-mac-button')).toBeDisabled();
  await scan(page, 'fresh key required at 390px');
});
