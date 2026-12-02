# Plan: more combosquat words

Spec: `../specs/2026-11-29-combosquat-words-design.md`

1. In `app/tests/permute.test.js`, assert that each of the 13 new words produces both the joined
   and the hyphenated candidate, that the worst-case count stays at 350 or fewer, and update the
   two exact counts from 10 words to 23. Run the file and see it fail.
2. Add the words to `WORDS` in `app/src/services/watch/permute.js`. Run the file and see it pass.
3. Run `npm run lint`, `npm run typecheck`, `npm test`, `npm audit`.
4. Commit with explicit paths.
