# PacketPulse: Network Traffic Simulator & Anomaly Audit System

A Qt 6 Widgets + MySQL desktop app for the Data Structures and Database Systems courses.
It simulates network traffic, keeps every packet in a hand-written **DoublyLinkedList**, indexes them
in two hand-written **AVL trees** (by timestamp and by size), checks them against alert rules and
saves whole sessions to a 16-table MySQL schema in a single transaction.

```
PacketPulse/
├── CMakeLists.txt, run.bat, README.md
├── sql/        01_schema.sql  02_seed.sql  03_queries.sql
├── include/    core/ (Packet, Device, SimulationConfig, DoublyLinkedList, AVLTree, TrafficSimulator, RuleEngine)
│               db/DatabaseManager.h   ui/ThemeManager.h  ui/MainWindow.h
├── src/        main.cpp  core/  db/  ui/
└── resources/  light.qss  dark.qss  resources.qrc
```

---

## 1. What you need (Windows)

| Tool | Notes |
|---|---|
| **Qt 6** (6.5 or newer) | Qt Online Installer → pick **MinGW 64-bit** kit, plus **Sources** (needed to build QMYSQL) and, under *Developer and Designer Tools*, the matching **MinGW** compiler, **CMake** and **Ninja** |
| **CLion** | Any recent version |
| **MySQL Server 8.4 LTS** + **MySQL Workbench** | Already on your laptop. The Server install folder must contain `include\mysql.h`, `lib\libmysql.lib` and `lib\libmysql.dll` |
| **Microsoft Visual C++ Redistributable (x64)** | `libmysql.dll` needs it. Usually already installed |

Below, `C:\Qt\6.8.3` is an example. Replace it with your real Qt version folder everywhere.

---

## 2. Create the database (MySQL Workbench)

1. Open Workbench and connect to your local instance (root, port 3306).
2. **File → Open SQL Script → `sql/01_schema.sql`** and run it with the lightning bolt (execute all).
   It creates the `packetpulse` database, all 16 tables, indexes and 16 triggers.
3. Open **`sql/02_seed.sql`** and run it the same way.
4. Check it:
   ```sql
   USE packetpulse;
   SELECT COUNT(*) FROM packets;   -- 49
   SELECT COUNT(*) FROM alerts;    -- 5
   ```
5. Optional: open `sql/03_queries.sql` and run any query on its own (put the cursor in it and press Ctrl+Enter).

Optional, a separate app user instead of root:
```sql
CREATE USER 'packetpulse'@'localhost' IDENTIFIED BY 'choose_a_password';
GRANT ALL PRIVILEGES ON packetpulse.* TO 'packetpulse'@'localhost';
```

Re-running `01_schema.sql` drops and recreates everything, so it's also the "reset" button.

---

## 3. The QMYSQL driver (one-time setup)

Qt 6's installer **does not ship the MySQL driver** (`qsqlmysql.dll`). You build it once from the
Qt sources. If this fails, skip to the QODBC fallback in section 4.

Open a normal **Command Prompt** (not PowerShell), then:

```bat
set PATH=C:\Qt\Tools\mingw1310_64\bin;C:\Qt\Tools\Ninja;C:\Qt\Tools\CMake_64\bin;%PATH%

mkdir C:\build-sqldrivers
cd C:\build-sqldrivers

C:\Qt\6.8.3\mingw_64\bin\qt-cmake.bat -G Ninja C:\Qt\6.8.3\Src\qtbase\src\plugins\sqldrivers ^
  -DCMAKE_INSTALL_PREFIX=C:\Qt\6.8.3\mingw_64 ^
  -DMySQL_ROOT="C:\Program Files\MySQL\MySQL Server 8.4"

cmake --build .
cmake --install .
```

- The MinGW folder name (`mingw1310_64`) depends on your Qt version. Look in `C:\Qt\Tools\`.
- At the end of the configure step the summary must say **MySql ... yes**. If it says *no*, CMake didn't find
  `mysql.h` / `libmysql.lib`. Give the paths directly instead of `MySQL_ROOT`:
  `-DMySQL_INCLUDE_DIR="C:\Program Files\MySQL\MySQL Server 8.4\include" -DMySQL_LIBRARY="C:\Program Files\MySQL\MySQL Server 8.4\lib\libmysql.lib"`
- If MinGW won't link the `.lib`, point `MySQL_LIBRARY` at `lib\libmysql.dll` instead (MinGW can link a DLL directly).
- If your Server folder has no `include` or `lib`, download the **MySQL Community Server 8.4 ZIP Archive (Windows x64)**,
  unzip it anywhere, and use that folder as `MySQL_ROOT`.

Success = `C:\Qt\6.8.3\mingw_64\plugins\sqldrivers\qsqlmysql.dll` now exists.

**`libmysql.dll` must be next to `PacketPulse.exe` at runtime.** The CMake build copies it automatically from
`PP_MYSQL_DIR\lib` (and the `libssl-3-x64.dll` / `libcrypto-3-x64.dll` it needs from `bin`). `run.bat` also adds
those folders to `PATH`. If you ever see **"Driver not loaded"**, it almost always means `libmysql.dll` wasn't found.

---

## 4. QODBC fallback (no driver build needed)

Qt already ships `qsqlodbc.dll`.

1. Install **MySQL Connector/ODBC** (64-bit) from dev.mysql.com.
2. Open **ODBC Data Sources (64-bit)** → *Drivers* tab and copy the exact driver name,
   e.g. `MySQL ODBC 9.4 Unicode Driver`.
3. In PacketPulse click **Connect DB**, choose **QODBC**, paste that name into *ODBC driver name*, fill host/port/user/password.

The app builds a DSN-less connection string and falls back to `SELECT LAST_INSERT_ID()` because ODBC
doesn't always return `lastInsertId()`.

---

## 5. Build in CLion

1. **File → Open** the `PacketPulse` folder.
2. **Settings → Build, Execution, Deployment → Toolchains**: add a **MinGW** toolchain whose folder is
   `C:\Qt\Tools\mingw1310_64` (Qt's own MinGW, so it matches the Qt kit). Move it to the top.
3. **Settings → Build, Execution, Deployment → CMake**: add a **Release** profile (keep Debug too) with these CMake options:
   ```
   -DCMAKE_PREFIX_PATH=C:/Qt/6.8.3/mingw_64 -DPP_MYSQL_DIR="C:/Program Files/MySQL/MySQL Server 8.4"
   ```
   Use forward slashes.
4. Pick the **Release** profile and build (hammer icon). The output goes to `cmake-build-release\PacketPulse.exe`.
   After linking, CMake automatically:
   - runs `windeployqt` (copies Qt DLLs, `platforms\`, `styles\`, `sqldrivers\` incl. `qsqlmysql.dll`)
   - copies `libmysql.dll` + OpenSSL DLLs
   - copies `sql\` next to the exe
5. Run from CLion with the green triangle, or double-click `run.bat`.

Because windeployqt runs on every build, the `cmake-build-release` folder is self-contained. You can zip it and run
it on another Windows PC (still needs the VC++ redistributable).

---

## 6. run.bat

Double-click it from the project folder. It:
- finds `PacketPulse.exe` in `cmake-build-release`, `cmake-build-relwithdebinfo`, `cmake-build-debug` or `build`
- adds Qt, MinGW and MySQL folders to `PATH` for that window only
- warns if `qsqlmysql.dll` or `libmysql.dll` is missing
- launches the app

If your Qt/MySQL are somewhere else, edit the three `set` lines at the top.

---

## 7. First run

1. The app opens on the **Dashboard** in offline demo mode (the built-in topology is the same as the seed data).
2. Click **Connect DB** → QMYSQL, `127.0.0.1`, `3306`, `packetpulse`, your user and password → **Connect**.
   Settings are saved to `config.ini` next to the exe. The password is saved only if you tick the box.
3. Pick a scenario, packet count and analyst → **SIMULATE** → **Save Session to DB**.

If MySQL is down or the driver is missing you get a warning box, and the app keeps working offline. It doesn't crash.

---

## 8. Satoshi font

Satoshi is free from Fontshare (fontshare.com/fonts/satoshi). Either:
- put the `.ttf`/`.otf` files in a `fonts\` folder next to `PacketPulse.exe`, **or**
- put them in `resources\fonts\` and uncomment the `/fonts` block in `resources\resources.qrc`, then rebuild.

If neither is there, the app falls back to the system sans-serif font. Settings → Appearance shows which font loaded.

---

## 9. How it works (viva notes)

### Data structures
- **`DoublyLinkedList<T>`**: raw `Node*` with `prev`/`next`. `pushBack`, `pushFront`, `popFront`, `popBack`,
  O(1) `remove(node)`, `clear`, forward/backward iteration. Rule of Five: the destructor frees every node,
  the copy constructor is a deep copy, copy assignment is copy-and-swap, and moves steal the head/tail pointers.
- The **capture buffer** is `DoublyLinkedList<Packet>`. Nodes never move in memory, so the AVL trees can store
  `Packet*` pointers into them. Each packet exists **once**; the trees are just indexes.
- **`AVLTree<Key, Value>`**: height is stored in each node, `balance = height(left) - height(right)`.
  All 4 cases: **LL → right rotate**, **RR → left rotate**, **LR → left then right**, **RL → right then left**.
  Duplicate keys (two packets with the same size) go into one node's `DoublyLinkedList<Value>`.
  `rangeQuery` skips whole subtrees outside `[min, max]`, so it costs O(log n + k).
  `isBalanced()` re-checks BST order, every balance factor and every stored height.
- **Why the timestamp tree shows almost only RR rotations**: timestamps always increase, so every insert goes to
  the far right. A plain BST would turn into a linked list (height = n). The AVL tree stays at about log₂ n
  (1500 packets → height 11). The size tree gets random keys, so it shows all four cases.
- **Inspector tab**: range queries and searches show AVL time next to a full linear scan of the list.
  For a narrow range or an exact key the AVL tree wins clearly. For a range that matches most packets, both are O(n).
  **Run Self-Test** inserts 50,000 random keys and checks everything.
- **RuleEngine** keeps a 1-second sliding window per rate rule as a `DoublyLinkedList<qint64>` queue
  (`pushBack` new timestamp, `popFront` old ones).

### Alert rule meanings
| Rule column set | Check |
|---|---|
| `max_packet_size` | `size_bytes > max` |
| `restricted_port` | TCP/UDP `dst_port == port` |
| `rate_threshold_per_sec` + `TCP` | bare SYN packets per second (SYN flood) |
| `rate_threshold_per_sec` + `ICMP` | echo requests per second (ping spike) |
| `rate_threshold_per_sec` + `ALL` | dropped packets per second |

`restricted_port` holds one port, so the seed has **7 rules**: the restricted-port rule is split into SSH 22, Telnet 23 and RDP 3389.

### Database
- **Class table inheritance**: `devices` → `hosts` / `routers` / `firewalls`; `packets` → `tcp_packets` / `udp_packets` / `icmp_packets`.
  The subtype PK is also the FK to the supertype.
- **Triggers** (`SIGNAL SQLSTATE '45000'`): subtype rows must match `device_type` / `protocol` (insert + update),
  the supertype type can't change while a subtype row exists, and `alerts.session_id` must equal its packet's `session_id`.
- **`ON UPDATE RESTRICT`** on `packets.src_interface_id` / `dst_interface_id`: MySQL 8 forbids cascading FK actions on
  columns used in a CHECK (`src_interface_id <> dst_interface_id`, error 3823).
- **Saving a session** is one transaction: `simulation_sessions` → `session_devices` → `packets` + subtype row each →
  `alerts` → update session to Completed. Any error → `rollback()`, nothing is written.
  IDs come from `query.lastInsertId()`. Every statement uses prepared statements with bound values.
- MySQL error codes are turned into readable messages (1062 duplicate, 1452 FK, 3819 CHECK, 1644 trigger, 2006/2013 lost connection).

### Demo script (5 min)
1. Dashboard → scenario **Mixed**, 1500 packets → **SIMULATE**. Point at AVL height staying ~11 while rotations climb, and Balanced = Yes.
2. **Save Session to DB** → show the log line (one transaction).
3. Inspector → Packet size 1000–1100 → **AVL Range Query** (AVL vs linear time). Switch to timestamp → **Show In-Order**. **Run Self-Test**.
4. Alerts → select a Critical alert → **Acknowledge Alert** → write an Incident Report.
5. SQL Audit → Q01 (port scan), Q02 (RANK window), Q07 (correlated subquery).
6. Topology → add a Router → show the routers subtype row in Workbench.
7. Settings → Dark Mode live. Raise *Unsafe packets* to 30% and simulate again to see more alerts.

---

## 10. Troubleshooting

| Problem | Fix |
|---|---|
| "QMYSQL driver not loaded" / "Driver not loaded" | `libmysql.dll` isn't next to the exe or on PATH. Rebuild (it's copied automatically) or use `run.bat` |
| "QMYSQL ... not available" (driver list has no QMYSQL) | `qsqlmysql.dll` missing from `sqldrivers\`. Do section 3, or use QODBC |
| Missing `Qt6Core.dll` / `libgcc_s_seh-1.dll` when double-clicking the exe | windeployqt didn't run. Check `-DCMAKE_PREFIX_PATH`, rebuild, or use `run.bat` |
| "only N of the 16 PacketPulse tables exist" | Run `01_schema.sql` and `02_seed.sql` in Workbench |
| Access denied for user | Wrong password, or the user has no grant on `packetpulse.*` |
| Save fails with a foreign key error after an offline run | The run used built-in demo IDs. Connect first, then simulate |
| CLion picks the wrong compiler | The Toolchain must be Qt's MinGW (`C:\Qt\Tools\mingw..._64`), not MSYS2 or Visual Studio |

Tested on Linux (Qt 6.4, MySQL 8.0.46): schema, seed, all 15 queries, simulation, save, alerts, reports,
themes and failure handling. The Windows steps follow Qt's and MySQL's docs but haven't been run on Windows here.
