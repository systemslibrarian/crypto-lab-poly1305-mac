import { expect, test } from '@playwright/test';
import { scan } from './gate';

test('the MAC lesson shows the appended byte and scopes the polynomial bound', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('.');
  const message = 'é🙂';
  const length = Buffer.byteLength(message, 'utf8');
  await page.locator('#message-input').fill(message);
  await expect(page.locator('#tampered-message-display')).toHaveJSProperty('textContent', message + ' ');
  await expect.soft(page.locator('#tampered-byte-summary')).toHaveText(
    `Added 0x20 (space). UTF-8 length: ${length} → ${length + 1} bytes.`,
  );
  await page.locator('#compute-mac-button').click();
  const originalTag = await page.locator('#tag-hex-display').innerText();
  await expect(page.locator('#verify-original-button')).toHaveAccessibleDescription(
    /tag matches these message bytes under this key.*separate replay check/,
  );
  await page.locator('#verify-original-button').click();
  await expect(page.locator('#verify-original-status')).toHaveText('VALID');
  await page.locator('#verify-message-button').click();
  await expect(page.locator('#verify-message-status')).toHaveText('INVALID');
  await expect(page.locator('#tag-hex-display')).toHaveText(originalTag);
  await expect.soft(page.locator('.stepper-intro')).toContainText('message length and an independent one-time pad');
  await expect.soft(page.locator('.reuse-intro')).toContainText('can leave multiple candidates');
  await scan(page, 'visible UTF-8 evidence at 390px');
});
