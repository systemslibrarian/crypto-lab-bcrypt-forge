import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';

const SOLUTION = `def recover(oracle) -> bytes:
    info = oracle.info(None)
    spent = 0
    # All words are equally likely, so try them in list order.
    for word in info["wordlist"]:
        # Stop before a guess that would go over the budget.
        if spent + info["units_per_guess"] > info["budget"]:
            break
        spent += info["units_per_guess"]
        # Same salt and cost as the record: a match is the password.
        if oracle.hash(word) == info["record"]:
            return word.encode("utf-8")
    # The budget is used up: the first word is now only a guess.
    return info["wordlist"][0].encode("utf-8")
`;

async function enter(page: Page): Promise<void> {
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await page.goto('#challenge');
  await expect(page.locator('#challenge')).toBeVisible();
  await expect(page.locator('#student-code')).toBeVisible();
}

async function select(page: Page, id: string): Promise<void> {
  await page.locator('#student-exercise').selectOption(id);
}

async function loadWorked(page: Page): Promise<void> {
  const disclosure = page.locator('#student-worked');
  if ((await disclosure.getAttribute('open')) === null) await disclosure.locator('summary').click();
  await page.locator('#student-load-worked').click();
}

async function runBatch(page: Page, trials: number): Promise<number> {
  await page.locator('#student-trials').fill(String(trials));
  await page.locator('#student-run').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', { timeout: 180_000 });
  await expect(page.locator('#student-completed')).toHaveText(String(trials));
  return Number(await page.locator('#student-wins').textContent());
}

async function scan(page: Page, label: string): Promise<void> {
  const results = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(results.violations.map((violation) => ({ id: violation.id, nodes: violation.nodes.map((node) => node.target.join(' ')) })), label).toEqual([]);
}

test.describe('Python Challenge', () => {
  test.setTimeout(300_000);

  test('standard identity, order, last tab, lazy runtime and legacy links remain exact', async ({ page }) => {
    const pythonRequests: string[] = [];
    page.on('request', (request) => { if (request.url().includes('/pyodide/')) pythonRequests.push(request.url()); });
    await page.goto('.');
    await expect(page.locator('.cl-hero + .challenge-callout a')).toHaveText('🎯 Challenge — write your own attack in Python and measure it →');
    await expect(page.locator('.panel-tab').last()).toHaveText(/Challenge/);
    for (const anchor of ['student-adversary', 'attack-challenge', 'challenge']) {
      await page.goto(`#${anchor}`);
      await expect(page).toHaveURL(/#challenge$/);
      await expect(page.locator('#student-code')).toBeVisible();
      await expect(page.locator('#tab-7')).toHaveAttribute('aria-selected', 'true');
      await expect(page.locator('#tab-7')).toHaveAttribute('aria-controls', 'challenge');
      await expect(page.locator('#challenge')).toHaveAttribute('role', 'tabpanel');
    }
    await expect(page.locator('#challenge h2')).toHaveText('Challenge');
    await expect(page.locator('.challenge-kind')).toHaveText('Recover');
    await expect(page.locator('.challenge-level')).toHaveText('Intermediate');
    await expect(page.locator('#challenge')).toHaveAttribute('data-language', 'python');
    await expect(page.locator('input[name="student-language"]')).toHaveCount(0);
    await expect(page.locator('#student-code')).toHaveValue(/^def recover\(oracle\) -> bytes:/);
    expect(await page.locator('[data-challenge-part]').evaluateAll((nodes) => nodes.map((node) => (node as HTMLElement).dataset.challengePart))).toEqual([
      'title', 'goal', 'intro', 'reference', 'editor', 'execution', 'results', 'solution', 'share', 'kit',
    ]);
    await expect(page.locator('#student-python-kit a')).toHaveAttribute('href', 'bcrypt-forge-python-kit.zip');
    expect(pythonRequests).toEqual([]);
  });

  test('the address follows the chosen tab, so the callout opens the Challenge again after another tab', async ({ page }) => {
    await page.goto('.');
    await page.locator('.challenge-callout a').click();
    await expect(page.locator('#tab-7')).toHaveAttribute('aria-selected', 'true');
    await page.locator('#tab-2').click();
    await expect(page).not.toHaveURL(/#/);
    await expect(page.locator('#challenge')).toBeHidden();
    await page.locator('.challenge-callout a').click();
    await expect(page.locator('#tab-7')).toHaveAttribute('aria-selected', 'true');
    await expect(page.locator('#student-code')).toBeVisible();
    await page.locator('#tab-1').click();
    await page.locator('#tab-7').click();
    await expect(page).toHaveURL(/#challenge$/);
    await page.locator('#tab-7').press('ArrowLeft');
    await expect(page.locator('#tab-6')).toHaveAttribute('aria-selected', 'true');
    await expect(page).not.toHaveURL(/#/);
  });

  test('the card asks for a prediction and the worked solution gives it', async ({ page }) => {
    await enter(page);
    await select(page, 'crack-bcrypt4');
    await expect(page.locator('#student-card')).toContainText('How many words can you hash with 1,000 work units at 16 units each?');
    await expect(page.locator('#student-card')).not.toContainText('62/229');
    await expect(page.locator('#student-card')).toContainText('oracle.info(None) is free.');
    await expect(page.locator('#student-worked')).toContainText('Expected success rate 62/229');
  });

  test('worked Python recovery reaches the independently derived predictions', async ({ page }) => {
    await enter(page);
    await select(page, 'crack-md5');
    await loadWorked(page);
    await expect(page.locator('#student-code')).toHaveValue(SOLUTION);
    expect(await runBatch(page, 12)).toBe(12);

    await select(page, 'crack-bcrypt4');
    await page.locator('#student-code').fill(SOLUTION);
    const cost4 = await runBatch(page, 100);
    expect(cost4).toBeGreaterThanOrEqual(10);
    expect(cost4).toBeLessThanOrEqual(45);

    await select(page, 'crack-bcrypt8');
    await page.locator('#student-code').fill(SOLUTION);
    const cost8 = await runBatch(page, 100);
    expect(cost8).toBeLessThanOrEqual(8);
  });

  test('the control without the comparison only guesses the first word', async ({ page }) => {
    await enter(page);
    await select(page, 'crack-md5');
    const control = SOLUTION.replace('if oracle.hash(word) == info["record"]:', 'if oracle.hash(word) == "no record":');
    expect(control).not.toBe(SOLUTION);
    await page.locator('#student-code').fill(control);
    // Chance 1/229 per game: 4 or more wins in 50 games has probability below 0.0002.
    expect(await runBatch(page, 50)).toBeLessThanOrEqual(3);
  });

  test('edits retire results, no-op events preserve them, reruns are fresh, and duplicates are ignored', async ({ page }) => {
    await enter(page);
    await page.locator('#student-code').fill('def recover(oracle) -> bytes:\n    return b"123456"\n');
    await page.locator('#student-trials').fill('10');
    await page.locator('#student-run').click();
    const first = await page.locator('#student-state').getAttribute('data-run-id');
    await page.locator('#student-run').dispatchEvent('click');
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', { timeout: 180_000 });
    await expect(page.locator('#student-batches-attempted')).toHaveText('1');
    await page.locator('#student-code').dispatchEvent('input');
    await page.locator('#student-trials').dispatchEvent('input');
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete');
    await expect(page.locator('#student-state')).toHaveAttribute('data-run-id', first!);
    await page.locator('#student-run').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', { timeout: 180_000 });
    expect(await page.locator('#student-state').getAttribute('data-run-id')).not.toBe(first);
    await expect(page.locator('#student-batches-attempted')).toHaveText('2');
    await page.locator('#student-code').fill('def recover(oracle) -> bytes:\n    return b"password"\n');
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'retired');
    await expect(page.locator('#student-state')).toContainText('Run again');
  });

  test('fail-closed errors identify wrong types, oracle refusal, exception, timeout and oversized sharing', async ({ page }) => {
    await enter(page);
    for (const [source, message] of [
      ['def recover(oracle) -> bytes:\n    return "not bytes"\n', 'Return the password as bytes'],
      ['def recover(oracle) -> bytes:\n    oracle.hash("")\n    return b"x"\n', '1 to 72 UTF-8 bytes'],
      ['def recover(oracle) -> bytes:\n    oracle.hash("\\ud800")\n    return b"x"\n', '1 to 72 UTF-8 bytes'],
      ["def recover(oracle) -> bytes:\n    raise ValueError('student boom')\n", 'student boom'],
    ] as const) {
      await page.locator('#student-code').fill(source);
      await page.locator('#student-run').click();
      await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 180_000 });
      await expect(page.locator('#student-state')).toContainText(message);
      await expect(page.locator('#student-completed')).toHaveText('0');
    }
    await select(page, 'crack-bcrypt8');
    await page.locator('#student-code').fill([
      'def recover(oracle) -> bytes:',
      '    info = oracle.info(None)',
      '    for word in info["wordlist"]:',
      '        try:',
      '            if oracle.hash(word) == info["record"]:',
      '                return word.encode("utf-8")',
      '        except Exception:',
      '            pass',
      '    return b"123456"',
      '',
    ].join('\n'));
    await page.locator('#student-run').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 180_000 });
    await expect(page.locator('#student-state')).toContainText('exceed the budget of 1000 modeled work units');
    await select(page, 'crack-md5');
    await page.locator('#student-code').fill('def recover(oracle) -> bytes:\n    while True:\n        pass\n');
    await page.locator('#student-run').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 180_000 });
    await expect(page.locator('#student-state')).toContainText('time limit');
    await page.locator('#student-code').fill('def recover(oracle) -> bytes:\n    return b"123456"\n');
    await runBatch(page, 10);
    await page.locator('#student-code').fill(`# ${'x'.repeat(9000)}\ndef recover(oracle) -> bytes:\n    return b"x"\n`);
    await page.locator('#student-share').click();
    await expect(page.locator('#student-share-status')).toContainText('too long to share as a link');
  });

  test('runtime-load failure names the cause, links the kit, and recovers', async ({ page }) => {
    await page.route('**/pyodide/**', (route) => route.fulfill({ status: 404, body: 'gone' }));
    await enter(page);
    await page.locator('#student-code').fill('def recover(oracle) -> bytes:\n    return b"123456"\n');
    await page.locator('#student-run').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 60_000 });
    await expect(page.locator('#student-state')).toContainText('Python could not be loaded');
    await expect(page.locator('#student-python-fallback a')).toHaveAttribute('href', 'bcrypt-forge-python-kit.zip');
    await page.unroute('**/pyodide/**');
    await runBatch(page, 10);
  });

  test('Share my solution puts only code in the fragment and never auto-runs it', async ({ page, context }) => {
    await enter(page);
    await select(page, 'crack-bcrypt4');
    const source = 'def recover(oracle) -> bytes:\n    return b"password"  # shared\n';
    await page.locator('#student-code').fill(source);
    await page.locator('#student-share').click();
    const link = await page.locator('#student-share-link').inputValue();
    const url = new URL(link);
    expect(url.search).toBe('');
    expect(url.hash.startsWith('#share=')).toBe(true);
    const second = await context.newPage();
    const requests: string[] = [];
    second.on('request', (request) => requests.push(request.url()));
    await second.goto(link);
    await expect(second.locator('#student-code')).toHaveValue(source);
    await expect(second.locator('#student-exercise')).toHaveValue('crack-bcrypt4');
    await expect(second.locator('#student-share-status')).toContainText('It has not been run');
    await expect(second.locator('#student-attempted')).toHaveText('0');
    expect(requests.some((request) => request.includes('share='))).toBe(false);
    expect(requests.some((request) => request.includes('/pyodide/'))).toBe(false);
  });

  for (const viewport of [{ width: 1280, height: 900 }, { width: 390, height: 844 }]) {
    test(`Challenge result and error pass accessibility at ${viewport.width}px`, async ({ page }) => {
      await page.setViewportSize(viewport);
      await enter(page);
      await page.locator('#student-code').fill('def recover(oracle) -> bytes:\n    return b"123456"\n');
      await runBatch(page, 10);
      await scan(page, 'Challenge complete');
      await page.locator('#student-code').fill('def recover(oracle) -> bytes:\n    return "wrong"\n');
      await page.locator('#student-run').click();
      await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 180_000 });
      await scan(page, 'Challenge error');
    });
  }
});
