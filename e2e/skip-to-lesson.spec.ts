import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

for (const [width, font] of [[390, 16], [900, 32]] as const) {
  test(`one skip link moves focus into the lesson at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 850 });
    await page.emulateMedia({ reducedMotion: 'reduce' });
    await page.goto('./');
    await page.addStyleTag({ content: `html { font-size: ${font}px; }` });
    const skip = page.getByRole('link', { name: 'Skip to content', exact: true });
    await expect.soft(skip).toHaveCount(1, { timeout: 1200 });
    await page.keyboard.press('Tab');
    await expect(skip.first()).toBeFocused();
    await page.keyboard.press('Enter');
    const lesson = page.getByRole('main');
    await expect(lesson).toBeFocused({ timeout: 1500 });
    await expect(page).toHaveURL(/#main-content$/);
    await page.keyboard.press('Tab');
    await expect.poll(() => lesson.evaluate(element => element.contains(document.activeElement))).toBe(true);

    const scan = await new AxeBuilder({ page }).include('.cl-topbar').include('.cl-skip-link')
      .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
    expect(scan.violations).toEqual([]);
  });
}
