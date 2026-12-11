# CQ Manager — Quality Certificate and Invoice Management

A local, multi-computer web system for tracking the issuance and delivery of quality certificates (QC) linked to invoiced sales, with real-time synchronization across the internal network.

## Features

- **Real-Time Sync:** Automatic updates across multiple computers on the same network using **Server-Sent Events (SSE)** with a polling fallback.
- **Per-User Authentication:** Individual login with employee name and password protected by PBKDF2-SHA256 hashing, `HttpOnly` cookie sessions, and external CORS blocking.
- **Smart Billing Import:** Reads CSV, TXT, HTML or XML files (or pasted text) and automatically detects new items, existing items, possible duplicates (side-by-side comparison) and discrepancies, with a 2-step confirmation.
- **Certification (QC) Workflow:** Status control (*Pending*, *In progress*, *Completed*, *Canceled*, *Certificate not required*), assignment per employee with distinct colors, quick notes, and a complete audit trail for every item.
- **Standard Copy Summary:** Automatically generates standardized text for sending certificates.
- **Progress Tracking and Export:** Percentage progress per employee and per invoice, plus Excel-compatible CSV export.

## Tech Stack

- **Backend:** Python 3 (standard library only: `http.server`, `sqlite3`, `hashlib`, `secrets`, `threading`)
- **Database:** SQLite in WAL mode (`cq_manager.db`)
- **Frontend:** HTML5, Tailwind CSS, Vanilla JavaScript and Lucide icons

## Project Structure

```
server.py     # HTTP + SSE server, SQLite storage, authentication
index.html    # Single-page frontend (served by server.py)
```

## Getting Started

1. Make sure **Python 3** is installed.
2. In a terminal, run:

```bash
python server.py
```

3. Open it in your browser:
   - **On this computer:** `http://localhost:8080`
   - **On other computers in the network:** `http://<LOCAL-IP>:8080`

> Always access the app through the server URL. Opening `index.html` directly from the folder will not work.

### Configuration

| Environment variable   | Default    | Description                         |
|------------------------|------------|-------------------------------------|
| `CQ_PORT`              | `8080`     | Port the server listens on          |
| `CQ_DEFAULT_PASSWORD`  | `demo@123` | Initial password for new users      |
| `CQ_NO_BROWSER`        | *(unset)*  | Set to `1` to skip auto-opening the browser |

### Demo Credentials

- **Default users:** `Analyst 1`, `Analyst 2`, `Collaborator 3`
- **Default password:** `demo@123` (change it with `CQ_DEFAULT_PASSWORD` before the first run)

> **Note:** When you add or rename employees in the **Team & Settings** tab, the login automatically uses the new name.

## Importing Billing Data

Use the **Daily Update** tab to upload a file or paste data. The first row must contain column headers (`;`, `,` or tab separated). Accepted headers:

| Field            | Accepted headers                                  |
|------------------|---------------------------------------------------|
| Invoice number   | `INVOICE NO`, `INVOICE NUMBER`, `INVOICE`         |
| Invoice date     | `INVOICE DATE` (`YYYY-MM-DD` or `DD/MM/YYYY`)     |
| Order            | `ORDER`, `ORDER NUMBER`                           |
| Purchase order   | `PURCHASE ORDER`, `PO`                            |
| Order item       | `ORDER ITEM`, `ITEM`                              |
| Item code        | `ITEM CODE`, `PART CODE`                          |
| Description      | `DESCRIPTION`                                     |
| Alloy            | `ALLOY`                                           |
| Ordered qty      | `ORDERED QTY`                                     |
| Invoiced qty     | `INVOICED QTY`, `QTY`                             |
| Reference        | `REFERENCE`                                       |
| Client           | `CLIENT`, `CUSTOMER`                              |
| Order notes      | `ORDER NOTES`, `NOTES`                            |

The original Portuguese ERP headers (`NUM NF`, `DT EMIS NF`, `PEDIDO`, `ORDEM CPR`, `NITEMPED`, `CD ITEM`, `DESCRIÇÃO`, `LIGA`, `QTDE PDV`, `QTDE NF`, `REFERÊNCIA`, `CLIENTE`, `OBS DO PEDIDO`) are still recognized, so existing exports keep working.

Click **Try with Sample** to load example data.

## Upgrading from the Portuguese Version

Databases created by the original Portuguese version are migrated automatically on startup (field names, statuses and the `PRONTO` flag are converted to the English schema). Back up `cq_manager.db` before upgrading. Audit-trail entries already written keep their original Portuguese text.
