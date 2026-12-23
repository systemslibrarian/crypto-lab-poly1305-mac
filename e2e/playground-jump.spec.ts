import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

for (const [width, text] of [[380, 16], [800, 32]] as const) {
  test(`the playground jump focuses its destination at ${width}px with ${text}px text`, async ({ page }) => {
    await page.setViewportSize({ width, height: 844 });
    await page.goto('./');
    await page.addStyleTag({ content: `html { font-size: ${text}px; }` });
    const strip = page.getByRole('navigation', { name: 'Exhibits', exact: true });
    const link = strip.getByRole('link', { name: 'MAC Playground' });
    const playground = page.getByRole('region', { name: 'MAC Playground' });

    await link.focus();
    await page.keyboard.press('Enter');

    await expect(page).toHaveURL(/#mac-playground$/);
    await expect(playground.getByRole('heading', { name: 'MAC Playground' })).toBeInViewport();
    await expect(link).toHaveAttribute('aria-current', 'true');
    await expect(strip.locator('[aria-current="true"]')).toHaveCount(1);
    await expect(playground).toBeFocused();
    await page.keyboard.press('Tab');
    await expect(playground.getByRole('button', { name: 'Generate New Key' })).toBeFocused();

    const scan = await new AxeBuilder({ page }).include('.exhibit-strip')
      .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
    expect(scan.violations).toEqual([]);
  });
}
