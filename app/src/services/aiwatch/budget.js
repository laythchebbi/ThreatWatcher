/**
 * Spending cap for one AI watch run. Before each call the worst case (estimated input plus the
 * provider's full output cap) must fit in what is left; afterwards the real usage is charged.
 */

/** @typedef {{ price: { inputPerMTok: number, outputPerMTok: number }, maxOutputTokens: number }} Priced */

/** @param {Priced} provider @param {{ inputTokens: number, outputTokens: number }} usage */
function costOf(provider, { inputTokens, outputTokens }) {
  return (
    (inputTokens * provider.price.inputPerMTok + outputTokens * provider.price.outputPerMTok) / 1e6
  );
}

/** Rough input size of one single-turn question: 1 token per 3 characters plus framing. */
function estimateInputTokens(question) {
  return Math.ceil(String(question).length / 3) + 20;
}

/** @param {number} capUsd */
function createBudget(capUsd) {
  const state = { spent: 0, capped: false };
  return {
    get spent() {
      return state.spent;
    },
    get capped() {
      return state.capped;
    },
    cap: capUsd,
    /** @param {Priced} provider @param {string} question */
    reserve(provider, question) {
      if (state.capped) return false;
      const worst = costOf(provider, {
        inputTokens: estimateInputTokens(question),
        outputTokens: provider.maxOutputTokens,
      });
      if (state.spent + worst > capUsd) {
        state.capped = true;
        return false;
      }
      return true;
    },
    /** @param {Priced} provider @param {{ inputTokens: number, outputTokens: number }} usage */
    charge(provider, usage) {
      const usd = costOf(provider, usage);
      state.spent += usd;
      return usd;
    },
  };
}

module.exports = { createBudget, costOf, estimateInputTokens };
