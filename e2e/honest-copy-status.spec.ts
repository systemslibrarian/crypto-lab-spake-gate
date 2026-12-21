import AxeBuilder from '@axe-core/playwright'
import { expect, test } from '@playwright/test'

test('an honest exchange announces clipboard outcomes without losing keyboard focus', async ({ page }) => {
  await page.addInitScript(() => {
    let attempts = 0
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText: async (value: string) => {
        attempts++
        if (attempts === 1) throw new DOMException('Denied', 'NotAllowedError')
        if (attempts === 3) await new Promise<void>(resolve => {
          Object.defineProperty(window, 'finishClassroomCopy', { value: resolve })
        })
        sessionStorage.setItem('honest-sample-copy', value)
      } },
    })
  })
  await page.goto('./#goodday')
  const panel = page.locator('#goodday')
  const key = panel.locator('.sess-key button').first()
  const hex = (await key.getAttribute('title'))!.split('\n')[0]
  const status = panel.getByRole('status', { name: 'Value copy' })
  await key.press('Enter')
  await expect(key).toHaveText('copy unavailable')
  await expect(status).toHaveText('SPAKE2 session key: copy unavailable.')
  await expect(key).toBeFocused()
  await key.press('Space')
  await expect(key).toHaveText('copied')
  await expect(status).toHaveText('SPAKE2 session key: copied.')
  await expect(key).toBeFocused()
  expect(await page.evaluate(() => sessionStorage.getItem('honest-sample-copy'))).toBe(hex)
  await key.press('Enter')
  await expect(status).toBeEmpty()
  await panel.getByRole('button', { name: /Compute a fresh exchange/ }).press('Enter')
  await expect(panel.getByRole('status', { name: 'Exchange sample' })).toContainText('Sample 2')
  await page.evaluate(() => Reflect.get(window, 'finishClassroomCopy')())
  await expect(status).toBeEmpty()
  await expect(key).toHaveAccessibleName(/copy SPAKE2 session key/)
  const scan = await new AxeBuilder({ page }).include('#goodday')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa']).analyze()
  expect(scan.violations).toEqual([])
})

test('an honest exchange finishes one clipboard write before accepting another', async ({ page }) => {
  await page.addInitScript(() => {
    let writes = 0
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText: async (value: string) => {
        document.body.dataset.classroomWrites = String(++writes)
        if (writes === 1) await new Promise<void>(resolve => {
          Object.defineProperty(window, 'completeFirstCopy', { value: resolve })
        })
        sessionStorage.setItem('honest-sample-copy', value)
      } },
    })
  })
  await page.goto('./#goodday')
  const panel = page.locator('#goodday')
  const keys = panel.locator('.sess-key button')
  const first = keys.first()
  const second = keys.last()
  const firstValue = (await first.getAttribute('title'))!.split('\n')[0]
  const secondValue = (await second.getAttribute('title'))!.split('\n')[0]
  const status = panel.getByRole('status', { name: 'Value copy' })

  await first.press('Enter')
  await expect(page.locator('body')).toHaveAttribute('data-classroom-writes', '1')
  await second.press('Space')
  await expect(second).toBeFocused()
  await expect(page.locator('body')).toHaveAttribute('data-classroom-writes', '1', { timeout: 2000 })
  await expect(status).toHaveText('A copy is in progress. Try again when it finishes.')
  await page.evaluate(() => Reflect.get(window, 'completeFirstCopy')())
  await expect(status).toHaveText('SPAKE2 session key: copied.')
  expect(await page.evaluate(() => sessionStorage.getItem('honest-sample-copy'))).toBe(firstValue)

  await second.press('Space')
  await expect(status).toHaveText('SPAKE2+ session key: copied.')
  await expect(second).toBeFocused()
  expect(await page.evaluate(() => sessionStorage.getItem('honest-sample-copy'))).toBe(secondValue)
  const scan = await new AxeBuilder({ page }).include('#goodday')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa']).analyze()
  expect(scan.violations).toEqual([])
})
