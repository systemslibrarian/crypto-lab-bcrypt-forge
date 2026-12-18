import { expect, test } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

test('the Verify lesson scopes the timing charts to classroom loops', async ({ page }) => {
  await page.goto('.');
  await expect(page.locator('.cl-hero-desc')).toContainText('The Verify panel compares two classroom loops');
  await page.getByRole('tab', { name: 'Verify', exact: true }).click();
  const lesson = page.getByRole('tabpanel', { name: 'Verify' });
  await expect(lesson).toContainText('This chart does not time bcrypt.compare()');
  await expect(lesson.getByRole('group', { name: 'Full-scan classroom loop timings' })).toHaveCount(1);
  await expect(lesson.getByRole('group', { name: 'Early-exit classroom loop timings' })).toHaveCount(1);
  const { violations } = await new AxeBuilder({ page }).include('#panel-4')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(violations).toEqual([]);
});
