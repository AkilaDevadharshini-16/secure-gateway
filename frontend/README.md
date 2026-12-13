# Secure Chatbot Gateway - web UI

React + TypeScript + Vite + Tailwind + Recharts. Talks to the FastAPI backend under `/api`.

## Run it (development)
Two terminals.

```
# terminal 1: the API (from backend/, venv active)
uvicorn app.main:app --reload

# terminal 2: the UI (from frontend/)
npm install
npm run dev
```
Open http://localhost:5173. Vite forwards `/api` to http://127.0.0.1:8000, so there is nothing to configure.

## Run it as one process (what you demo)
```
cd frontend
npm run build
cd ../backend
uvicorn app.main:app
```
Open http://127.0.0.1:8000 - FastAPI serves the built UI and the API from the same address.
If the page is ever blank, open the browser console (F12). A line starting "Refused to ..." means the
Content-Security-Policy blocked something: set the environment variable `GATEWAY_CSP=off` to confirm, then fix the cause.

## Pages
| Page | Who | What |
|---|---|---|
| Chat | everyone | Protected bot, naive bot, or both side by side; decision panel; removed poisoned sentences; leak warning |
| Dashboard | admin | Decisions, top rules, OWASP categories, latency, latest benchmark chart |
| Security events | admin | Filterable audit trail, row details, CSV export |
| Benchmark | admin | Run the naive-vs-protected benchmark and the layer ablation; download reports |

## Tests
```
npm test                     # 65 unit tests (mocked API)
npm run typecheck

# against a real running backend with seeded demo users:
set API_URL=http://127.0.0.1:8000     (PowerShell: $env:API_URL="http://127.0.0.1:8000")
set PASSWORD=<the seed password>      (PowerShell: $env:PASSWORD="...")
npm test -- integration
```

## Security notes
- The token is kept in `sessionStorage` (gone when the tab closes). It is sent as a Bearer header.
- Every model answer, document title and log entry is rendered as plain text; the code never uses `dangerouslySetInnerHTML`.
- An expired or revoked token (HTTP 401) signs the user out automatically.
- Admin pages are hidden from other roles and are only downloaded by admins; the API enforces the role either way.
