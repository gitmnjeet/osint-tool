# TraceSutra | Investigator OSINT Assistant

**ISEA HackDefend ’26 · PS03 · Software**

The web workspace brings the relationship map, trust labels, supporting records and review actions together. For a presentation, use the offline demo. For persistent case work, use the signed-in web app.

![Interactive case review with a relationship map and its source records](docs/Case-review.png)

## Open the demo immediately

Extract the ZIP. Open **frontend/public/TraceSutra-Demo.html** in Chrome, Edge or another current desktop browser. Everything required for the two exercises is in that file. The demo works without an account, API keys or an internet connection.

1. Start with the **Nila scholarship** case. Finding F07 compares a grant notice, a public profile and a mirror of that profile. Open the source records to inspect the field, reference, UTC time, search parameters and SHA-256 digest.
2. Under **Exclude**, select **Profile and mirror**. Three findings depend on that source group. The map now shows 11 of the original 14 findings. Choose **Restore source**.
3. Under **Try an example**, choose **IP**. F11 shows why two websites at one IP do not establish common ownership. Select **Reset** and try the other six examples.
4. Select an edge, use the arrows to browse findings or choose a classification to filter the list. **Sources** includes a rate-limited request. **Timeline** sorts the stored records by collection time.
5. Select **Verify records**. Add a note under **Add a review note**. Use **Export review** to download JSON or print to PDF. Search, classification and source filters apply to the exported findings. Notes stay in this tab until reload and export only with their associated findings.
6. Switch to **Website check** to compare the University of Bern website in two transcribed public records. The timestamps describe transcription. Whether the records are independent remains unknown.

The first exercise is fictional. Its APK example uses a package name and a text marker. The second exercise uses preloaded teaching extracts from [ROR](https://ror.readme.io/docs/ror-data-structure) and [Wikidata](https://www.wikidata.org/wiki/Q659080). Neither exercise runs online lookups. The sample hash compares the saved reference, time, parameters and body against a bundled baseline. It cannot establish authorship or authenticity.

## Run the full web app

Use a fresh extracted directory and Python 3.12. The prebuilt React app is included in **frontend/dist**. The first setup requires internet access for Python packages. Run the following command from the folder containing this README.

**Windows PowerShell**

```powershell
py -3.12 start_local.py --setup
```

**Linux or macOS**

```bash
python3.12 start_local.py --setup
```

Open [http://127.0.0.1:8000](http://127.0.0.1:8000), create a local account and sign in. The workspace starts empty. Selecting **Explore a sample case** opens a separate offline exercise. It keeps training records out of your case database.

The launcher creates a local Python environment, installs the backend requirements and starts both the API and UI on the loopback interface. Press **Ctrl+C** to stop. On later runs, omit `--setup`. To change the port, add `--port 8080` and open [http://127.0.0.1:8080](http://127.0.0.1:8080).

By default the app creates **backend/tracesutra.db** and **.local-secret**. Keep database files, local secrets, environment files, uploads and exports private. No user database, credentials or provider keys are bundled. This launcher is for local development. Assess access controls, provider terms, secret management, storage security, retention and applicable law before using sensitive records. Preserve a backup before applying any changes to an existing installation. See [database migrations](docs/DATABASE_MIGRATIONS.md).

## Use the signed-in review

- **Ctrl+K** or **Cmd+K** searches permitted cases and tools. Choose a case by title or reference. The sidebar carries the active case ID between compatible tools.
- **Case review** searches saved values, relationships and source records. Input tags are hints. A string such as `org.example.nila` may be an Android package or a host. Use the original case tools to validate the type.
- The map focuses on a selected link and nearby entities. A narrow screen shows the selected pair. Use **Findings** to browse every visible relationship or **Full graph** for the full case graph.
- **Verified** applies to a specific recorded observation. **Matching Indicator** means records overlap. **Unverified Lead** requires further support. A shared IP, username or URL by itself cannot establish identity.
- **Exclude** changes only the current view. Saved cases group records by source name. The exercise also groups a known mirror with its original. The view sets affected links aside, including links with partial support. It preserves the saved confidence labels. Failed and negative results never support a displayed link.
- **Review this link** opens the original case review drawer. Authorized reviewers can give a written reason, request corroboration or reject a false link. Dismissed links leave the active map. The existing review history retains those decisions.
- **Verify records** invokes the full ledger's existing content and chain check and records the verification event. The filter does not limit this action. **Case reports** opens the existing permission-controlled report workflow. View filters do not rewrite official reports.
- The review endpoint returns selected record fields and case-scoped relationships. It excludes raw provider responses. An individual section above 2,000 rows redirects the user to the existing paginated tools through a limit notice. This avoids displaying conclusions based on truncated support.

## Development and verification

For development with live reload, start the API and Vite separately. Stop the single-port launcher first. Use the Python environment installed during setup.

```bash
cd backend
../.venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

In a second terminal with Node.js 24 and npm, run the following from the extracted project root.

```bash
cd frontend
npm ci
npm run dev -- --host 127.0.0.1
```

Open [http://127.0.0.1:5173](http://127.0.0.1:5173). Use `npm test` in **frontend** for the eight review tests. Run `npm run build` to regenerate both the offline HTML and the production browser assets after changes. Use `npm run demo` to rebuild just the standalone exercise. The launcher reads the production assets.

From **backend**, run `../.venv/bin/python -m pytest -q` for the backend suite. On Windows, use `..\.venv\Scripts\python.exe` in place of `../.venv/bin/python`.

## What changed

| Part | Files |
| --- | --- |
| Review, source exclusion, map, sample cases and export | frontend/src/review |
| Case search and navigation | frontend/src/components/CaseSearch.jsx, Sidebar.jsx, TopNavbar.jsx |
| Signed-in review and first-run experience | frontend/src/pages/CaseReviewPage.jsx, OverviewPage.jsx, LoginPage.jsx |
| Permission-checked case summary | backend/app/api/routes/case_review.py |
| Tests | backend/tests/test_case_review.py and frontend/tests/review.test.js |
| Offline bundler and local launcher | frontend/scripts/build-demo.mjs and start_local.py |

The original mobile project, provider integrations and historic phase reports remain in the archive. The changes target the web app. Browser checks used synthetic local cases. External provider availability, the native mobile app and production deployments were outside these checks. See [test notes](docs/Review-tests.md) and [web dependency notices](docs/Web-dependency-notices.txt).
