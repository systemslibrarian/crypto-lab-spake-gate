import { expect, test } from '@playwright/test'
import { createHash, hkdfSync } from 'node:crypto'

test('two honest exchanges derive their own keys from fresh transcripts', async ({ page }) => {
  await page.goto('./#goodday')
  const columns = page.locator('.goodday-col')
  const prior: string[] = []
  for (let round = 0; round < 2; round++) {
    for (const index of [0, 1]) {
      const col = columns.nth(index)
      await expect(col.locator('.wire-size')).toHaveText(['65 bytes', '65 bytes', '32 bytes', '32 bytes'])
      const transcript = await col.locator('.tt-dump code').textContent()
      const digest = createHash('sha256').update(Buffer.from(transcript!, 'hex')).digest()
      const expected = index === 0
        ? digest.subarray(0, 16)
        : Buffer.from(hkdfSync('sha256', digest, Buffer.alloc(0), 'SharedKey', 32))
      const key = (await col.locator('.sess-key button').getAttribute('title'))!.split('\n')[0]
      expect(key).toBe(expected.toString('hex'))
      if (round > 0) expect(key).not.toBe(prior[index])
      prior[index] = key
    }
    if (round === 0) await page.getByRole('button', { name: /Run one honest login/ }).click()
  }
})

for (const mode of ['unavailable', 'rejected'] as const) {
  test(`clipboard ${mode} reports failure and keeps the original value available`, async ({ page }) => {
    await page.addInitScript((mode) => {
      const value = mode === 'unavailable' ? undefined : {
        writeText: async () => { throw new DOMException('Denied', 'NotAllowedError') },
      }
      Object.defineProperty(navigator, 'clipboard', { configurable: true, value })
    }, mode)
    await page.goto('./#goodday')
    const chip = page.locator('.goodday .sess-key button').first()
    const original = await chip.textContent()
    const title = await chip.getAttribute('title')
    await chip.click()
    await expect(chip).toHaveText('copy unavailable')
    await expect(chip).not.toHaveClass(/copied/)
    await expect(chip).toHaveAttribute('title', title!)
    await expect(chip).toHaveText(original!)
  })
}
