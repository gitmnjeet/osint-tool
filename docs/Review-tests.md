# Review test record

The project was checked with Linux, Python 3.12, Node.js 24 and Chromium. The prebuilt UI was tested through the local launcher as well as the Vite development server. The Windows command uses the Python launcher and was not exercised on Windows.

| Check | Observed result |
| --- | --- |
| Backend suite | 72 passed. The test client emitted a dependency deprecation warning. |
| Frontend suite | 8 passed, including a deliberately changed sample record, partial support and exclusion of a mirror. |
| Production build | Passed. The main JS asset changed from about 1,428 kB to 305 kB before gzip. Route-specific code now loads separately. This compares entry bundles only. |
| Offline exercise | Both sample baselines matched. All seven examples selected their intended finding. No external request occurred during the exercise. |
| Filters and notes | Excluding the profile group set F06, F07 and F14 aside. The filtered JSON included 11 findings and the review note. The sample printout is [Example-review.pdf](Example-review.pdf). |
| Responsive layout | Checked demo widths of 320, 375, 414, 760, 1100 and 1440 CSS pixels. Checked the signed-in review at 379 and 1440 pixels. |
| Browser login and search | Used test accounts, Ctrl+K, a synthetic case with two records and an empty case. Switching cases cleared the previous evidence panel. |
| Review decisions | Checked one shared-IP lead, verified the two-record ledger, requested corroboration, reopened the finding and dismissed it with a written reason. The dismissed link left the active view. |
| Access control | Missing authentication and an unrelated account were denied. The response omitted raw records. An oversized section refused a partial projection. |
| Launcher | Fresh Python environment setup and local health check passed. The frontend, direct page links and offline demo served successfully. An unknown API path returned 404. |

These are functional checks. They do not measure investigator time savings, detection accuracy, legal admissibility or readiness for production.
