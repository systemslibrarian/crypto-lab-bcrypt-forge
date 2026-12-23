import { expect, test } from '@playwright/test';

const expected = [
  ['Official source (no DOI)', 'https://www.usenix.org/legacy/event/usenix99/full_papers/provos/provos.pdf'],
  ['Official source (no DOI)', 'https://eprint.iacr.org/2015/265'],
  ['Official source (no DOI)', 'https://eprint.iacr.org/2015/139'],
  ['doi:10.1145/1455526.1455530', 'https://doi.org/10.1145/1455526.1455530'],
  ['Official source (no DOI)', 'https://eprint.iacr.org/2016/104'],
  ['doi:10.1145/359168.359172', 'https://doi.org/10.1145/359168.359172'],
  ['doi:10.1007/978-3-540-45146-4_36', 'https://doi.org/10.1007/978-3-540-45146-4_36'],
  ['doi:10.48550/arXiv.2101.10374', 'https://doi.org/10.48550/arXiv.2101.10374'],
] as const;

test('Further reading is visible on initial load outside main in pinned order', async ({ page }) => {
  await page.goto('.');
  const section = page.locator('#further-reading');
  await expect(section).toBeVisible();
  await expect(section.getByRole('heading', { name: 'Further reading' })).toBeVisible();
  await expect(page.locator('main #further-reading')).toHaveCount(0);
  const links = section.locator('a');
  await expect(links).toHaveCount(expected.length);
  for (let index = 0; index < expected.length; index += 1) {
    await expect(links.nth(index)).toHaveText(expected[index]![0]);
    await expect(links.nth(index)).toHaveAttribute('href', expected[index]![1]);
  }
});
