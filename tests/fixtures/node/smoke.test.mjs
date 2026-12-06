import assert from 'node:assert/strict'
import {test} from 'node:test'

test('the selected Node runtime runs the repository test script', () => {
  assert.equal([2, 3, 5].reduce((sum, value) => sum + value, 0), 10)
})
