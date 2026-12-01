# v0.7.4 View Resource Safety

The canonical compiler rejects `take` in `view` functions, including a balanced `take`/`put` pair. A view function must not modify resource state. This change is a targeted compiler safety fix; it does not complete the Borrow Checker.
