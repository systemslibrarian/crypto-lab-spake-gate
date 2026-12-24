import { expect, test } from '@playwright/test'
import AxeBuilder from '@axe-core/playwright'

test('the ordinary exhibit links move keyboard focus to the lesson', async ({ page }) => {
  await page.goto('./')
  for (const id of ['mask', 'constants', 'matter']) {
    const jump = page.locator(`a.exhibit-strip-item[href="#${id}"]`)
    await jump.focus()
    await jump.press('Enter')
    await expect(page).toHaveURL(new RegExp(`#${id}$`))
    await expect(page.locator(`#${id}`)).toBeFocused({ timeout: 1200 })
    const { violations } = await new AxeBuilder({ page }).include(`#${id}`)
      .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze()
    expect(violations).toEqual([])
    await page.goBack()
    await expect(page).not.toHaveURL(/#(mask|constants|matter)$/)
  }
})
