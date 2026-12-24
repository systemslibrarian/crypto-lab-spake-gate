import { expect, test } from '@playwright/test'
import AxeBuilder from '@axe-core/playwright'

test('public point copy announces denied and successful keyboard attempts', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await page.goto('./#constants')
  const constants = page.locator('#constants')
  const point = constants.getByRole('button', { name: /copy M compressed/ })
  const expected = (await point.getAttribute('title'))!.split('\n')[0]
  const status = constants.getByRole('status', { name: 'Point encoding copy' })

  await page.evaluate(() => {
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText: async (text: string) => {
        if (!document.documentElement.hasAttribute('data-allow-copy')) {
          throw new DOMException('Denied', 'NotAllowedError')
        }
        document.documentElement.setAttribute('data-copied-point', text)
      } },
    })
  })

  await point.press('Enter')
  await expect(status).toHaveText('M compressed: copy unavailable.')
  await expect(constants.getByRole('button', { name: /copy unavailable: M compressed/ })).toBeFocused()

  await page.locator('html').evaluate(html => html.setAttribute('data-allow-copy', ''))
  await page.keyboard.press('Space')
  await expect(status).toHaveText('M compressed: copied.')
  await expect(constants.getByRole('button', { name: /copied: M compressed/ })).toBeFocused()
  await expect(page.locator('html')).toHaveAttribute('data-copied-point', expected)

  const scan = await new AxeBuilder({ page }).include('#constants')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze()
  expect(scan.violations).toEqual([])
})
