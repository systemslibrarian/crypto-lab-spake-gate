import { expect, test } from '@playwright/test'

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
