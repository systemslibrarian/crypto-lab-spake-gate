import { expect, test } from '@playwright/test'
import AxeBuilder from '@axe-core/playwright'

test('the HKDF reference explains both PAKE key schedules', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 900 })
  await page.goto('./')
  const reading = page.locator('#further-reading')
  const hkdf = reading.getByRole('listitem').filter({
    has: page.getByRole('link', { name: 'doi:10.17487/RFC5869', exact: true }),
  })
  await expect(hkdf.getByText('HKDF for PAKE key derivation.', { exact: true })).toBeVisible()
  await expect(hkdf).toContainText('SPAKE2 uses it to derive confirmation keys.')
  await expect(hkdf).toContainText('SPAKE2+ uses it to derive separate confirmation and shared keys.')
  const report = await new AxeBuilder({ page }).include('#further-reading')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze()
  expect(report.violations).toEqual([])
})

for (const width of [1280, 390, 320]) {
  test(`reading and idle cards fit at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 })
    await page.goto('./')
    const reading = page.locator('#further-reading')
    await expect(reading).toBeVisible()
    expect(await reading.evaluate(el => el.closest('main, details, [hidden]'))).toBeNull()
    for (const card of await page.locator('.jargon > *, .const-grid > *, .goodday-grid > *, .compromise-grid > *, .table-scroll').all()) {
      if (!(await card.isVisible())) continue
      const box = await card.boundingBox()
      expect(box).not.toBeNull()
      expect(box!.x).toBeGreaterThanOrEqual(0)
      expect(box!.x + box!.width).toBeLessThanOrEqual(width + 1)
    }
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width)
  })
}
