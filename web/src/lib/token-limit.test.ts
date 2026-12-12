// @ts-expect-error Node's built-in test runner loads the TypeScript source directly.
import { tokensFromMillions } from "./token-limit.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("zero million tokens stays unlimited", () => {
  assert.equal(tokensFromMillions(0), 0);
});

test("positive fractional token budgets round up and never become unlimited", () => {
  assert.equal(tokensFromMillions(0.0000001), 1);
  assert.equal(tokensFromMillions(0.000001), 1);
  assert.equal(tokensFromMillions(1.25), 1_250_000);
});

test("invalid and unsafe token budgets are rejected", () => {
  assert.equal(tokensFromMillions(-1), null);
  assert.equal(tokensFromMillions(Number.NaN), null);
  assert.equal(tokensFromMillions(Number.POSITIVE_INFINITY), null);
  assert.equal(tokensFromMillions((Number.MAX_SAFE_INTEGER + 1) / 1_000_000), null);
});
