import { expect, test } from '@playwright/test'
import AxeBuilder from '@axe-core/playwright'

test('M and N distinguish RFC derivation evidence from work rerun in-page', async ({ page }) => {
  await page.goto('.')

  const constants = page.locator('.constants')
  await expect(constants.getByText('RFC SHA-256 candidate-decoding seed')).toHaveCount(2)
  await expect(constants.getByText('RFC compressed point loaded and curve-checked by this demo')).toHaveCount(2)
  await expect(constants).toContainText('The derivation is documented separately')
  await expect(constants).toContainText('discrete logarithm of N under its proof assumptions')
  await expect(constants).not.toContainText('derived by hashing the seed')
})

test('onboarding and private transcript boundaries are visible and accessible', async ({ page }) => {
  await page.goto('.')
  const augmented = page.locator('#intro .jargon-item').filter({ has: page.getByText('Augmented', { exact: true }) })
  await expect(augmented).toContainText('secret scalar w0 and the point L')
  await expect(augmented).toContainText('The client also derives w1 from the password.')
  const matter = page.locator('#matter')
  await expect(matter).toContainText('extracts the setup passcode from the QR payload or manual pairing code')
  await expect(matter).toContainText('Thread network commissioning is a separate procedure.')
  for (const summary of await page.locator('#goodday .expert-details > summary').all()) {
    await summary.press('Enter')
  }
  await expect(page.locator('#goodday .expert-label', { hasText: 'Private key-derivation transcript TT' })).toHaveCount(2)
  await expect(page.locator('#goodday .wire')).toHaveCount(2)
  const scan = await new AxeBuilder({ page }).include('#intro').include('#goodday').include('#matter').include('#constants')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa']).analyze()
  expect(scan.violations).toEqual([])
})
