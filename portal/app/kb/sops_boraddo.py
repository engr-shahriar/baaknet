"""Knowledge base: Baak Boraddo (module key boraddo), number pool search, booking and approval."""
from .model import SOP, Shot, check, click, fill, goto, js, select, wait  # noqa: F401

DEMO_PW = "DemoPass12345"
RIPA = ("ripa@baak.local", DEMO_PW)
APPROVER = ("approver@baak.local", DEMO_PW)
PREFIX = "0960912/11"
SEARCH = [goto("/boraddo"), select("#sform select[name=p]", PREFIX), fill("#sform input[name=f1]", "0100"),
          fill("#sform input[name=f2]", "0108")]
TICK = js("(() => { [...document.querySelectorAll('.bor-sel')].slice(0, 3).forEach(c => { c.checked = true; c.dispatchEvent(new Event('change', {bubbles: true})); }); })()")
CSV = ("number,status,client,remarks\n09609120150,prebooked,Bengal Bank,Order 7781\n"
       "09609120151,prebooked,Bengal Bank,Order 7781\n09609120152,prebooked,Bengal Bank,Order 7781\n")

SOPS = [
    SOP("boraddo", "search", "Search numbers",
        "Find any number or range of numbers in the pool and see its status: Free, Prebooked, Allotted or Discontinued, "
        "with the client, who changed it, when, and remarks.",
        perms=["boraddo.view", "boraddo.approve"], pages=["/boraddo"],
        steps=[
            Shot("/boraddo", login=RIPA, do=SEARCH[1:],
                 marks={1: "nav:/boraddo", 2: "#sform select[name=p]", 3: "#sform input[name=f1]", 4: "#sform input[name=f2]",
                        5: "#sform button.btn-baak"}),
            "Open **Baak Boraddo → Search & book**.",
            "Pick the **Prefix** (number pool).",
            "In **Field 1**, type the first number (or only the digits after the prefix, e.g. `0100`).",
            "In **Field 2**, type the last number of the range, e.g. `0108`. Leave it empty to find every number that "
            "*contains* the digits of Field 1.",
            "Click **Search**.",
            Shot(None, login=RIPA, do=[*SEARCH, click("#sform button.btn-baak")],
                 marks={6: "main .badge.text-decoration-none", 7: "tr.bor-filters", 8: "#numTable thead tr:first-child th:nth-child(2)",
                        9: "#numTable tbody tr:first-child a[href^='/boraddo/numbers/']"}),
            "The coloured counters show how many are Free, Prebooked, Allotted and Discontinued. Click one to show only those.",
            "Type in the small boxes under the column titles to filter by client, status, date, remarks …",
            "Click a column title to sort by it (click again for the other direction).",
            "Click a number to see its full information and every change made to it.",
        ],
        tips=["Leading 0 can be left out: `9609120100` finds `09609120100`.",
              "**Columns** (bottom right) hides or reorders columns, just for you."],
        related=["book", "export"]),

    SOP("boraddo", "book", "Book or allot numbers",
        "Change one or many numbers (status, client, remarks …). The change goes to an approver first; the numbers are "
        "locked until they decide.",
        perms=["boraddo.request"], pages=["/boraddo"],
        steps=[
            Shot(None, login=RIPA, do=[*SEARCH, click("#sform button.btn-baak"), TICK],
                 marks={1: "#numTable tbody tr:nth-child(-n+3) .bor-sel", 2: "#changeBtn"}),
            "Search the numbers (see *Search numbers*) and **tick** the ones you want. The box at the top ticks the whole page; "
            "**Select all** takes every number found.",
            "Click **Change selected…**.",
            Shot(None, login=RIPA, height=1180, do=[*SEARCH, click("#sform button.btn-baak"), TICK, click("#changeBtn"), wait(400),
                                       check("#set_status"), select("#changeModal select[name=status]", "prebooked"),
                                       check("#set_client"), fill("#changeModal input[name=client]", "Acme Telecom Ltd"),
                                       check("#set_remarks"), fill("#changeModal textarea[name=remarks]", "Hunting group for call centre"),
                                       fill("#changeModal input[name=note]", "Order 2026-118")],
                 marks={3: ["#set_status", "#changeModal select[name=status]"], 4: ["#set_client", "#changeModal input[name=client]"],
                        5: "#changeModal textarea[name=remarks]", 6: "#changeModal input[name=note]", 7: "#changeModal .modal-footer .btn-baak"},
                 then=[click("#changeModal .modal-footer .btn-baak")]),
            "Tick **Status** and pick the new status: **Prebooked** (reserved), **Allotted** (given to the client), **Free** or **Discontinued**.",
            "Tick **Client name** and type the client. Only ticked fields change.",
            "Add **Remarks** (or other fields) if needed.",
            "Type a **note** for the approver, e.g. the order number.",
            "Click **Send for approval**.",
        ],
        result="A change request is created. The approvers get an email and a red bell notification. You get one when they decide.",
        tips=["A ticked field with an empty box clears that field.",
              "You can follow your requests under **Change requests → My requests**."],
        related=["approve", "import"]),

    SOP("boraddo", "approve", "Approve or reject a number request",
        "Approvers check a booking request, may correct it, and approve or reject it.",
        perms=["boraddo.approve"], pages=["/boraddo/requests"],
        steps=[
            Shot("/boraddo/requests", login=APPROVER, marks={1: "nav:/boraddo/requests", 2: "main .nav", 3: "main table a.btn-danger"}),
            "Open **Baak Boraddo → Change requests** (or click the link in the email / the red bell).",
            "The **Pending** tab lists requests waiting for a decision.",
            "Click **Review**.",
            Shot(None, login=APPROVER, do=[goto("/boraddo/requests"), click("main table a.btn-danger"),
                                           fill("#decideForm input[name=note]", "Approved, invoice follows")],
                 marks={4: "main h1", 5: "#decideForm .card-body", 6: "#decideForm input[name=note]",
                        7: "#decideForm button[value=approve]", 8: "#decideForm button[value=reject]"},
                 height=1100, then=[click("#decideForm button[value=approve]")]),
            "Check who asked, the note, and the numbers with their current information (list below).",
            "You may correct the requested values before deciding (tick a field to change it).",
            "Type a note for the requester if you like.",
            "Click **Approve**: the numbers change now …",
            "… or **Reject**: nothing changes and the numbers are unlocked.",
        ],
        result="The requester gets an email and a bell notification. Every number keeps the change in its history.",
        tips=["You cannot approve your own request unless *self-approval* is switched on in **Prefixes & approvers**."],
        related=["book"]),

    SOP("boraddo", "history", "See the history of a number",
        "Every number has its own page with all its information and every change: who asked, who approved, and when.",
        perms=["boraddo.view", "boraddo.approve"], pages=["/boraddo/numbers/"],
        steps=[
            Shot("/boraddo/numbers/09609120100", login=RIPA, marks={1: "main h1", 3: "main table"}),
            "In the search results, click a number. Its page opens with the current status, client, dates and every field.",
            "Use the link at the top to go back to your search.",
            "The history table lists every change with the old and new value and the request it came from.",
        ]),

    SOP("boraddo", "import", "Import numbers from a CSV (Excel) file",
        "Change many numbers at once from a CSV file. You see every change before it is sent for approval.",
        perms=["boraddo.import"], pages=["/boraddo/transfer"],
        steps=[
            Shot("/boraddo/transfer", login=RIPA,
                 do=[("upload", "form[action='/boraddo/import'] input[type=file]", "bengal-bank.csv", CSV),
                     fill("form[action='/boraddo/import'] input[name=note]", "Bengal Bank order 7781")],
                 marks={1: "nav:/boraddo/transfer", 2: "a[href='/boraddo/template.csv']", 3: "form[action='/boraddo/import'] input[type=file]",
                        4: "form[action='/boraddo/import'] input[name=note]", 5: "form[action='/boraddo/import'] button.btn-baak"},
                 then=[click("form[action='/boraddo/import'] button.btn-baak")]),
            "Open **Baak Boraddo → Import / export CSV**.",
            "First time: click **Download a template** and fill it in Excel. Save it as **CSV**. "
            "Only the columns you include are changed; `-` in a cell clears that field.",
            "Choose your CSV file.",
            "Type a note for the approver.",
            "Click **Check file**.",
            Shot(None, login=RIPA, marks={6: "main .card.mt-3 .card-header", 7: "form[action='/boraddo/import/confirm'] button"},
                 then=[click("form[action='/boraddo/import/confirm'] button")]),
            "Read the preview: every number, its **current** value and the **new** value. Numbers that already have information are shown in red.",
            "If all is right, click **Confirm and send for approval** (tick the box first when existing information is overridden).",
        ],
        tips=["Ranges work in the number column: `09609120100-09609120199`.",
              "Errors (wrong prefix, wrong length) are listed with the line number."],
        related=["approve", "export"]),

    SOP("boraddo", "export", "Export numbers to Excel",
        "Download the numbers you see (after a search and filters) or a whole pool as a CSV file for Excel.",
        perms=["boraddo.view"], pages=["/boraddo/transfer", "/boraddo"],
        steps=[
            Shot("/boraddo/transfer", login=RIPA, marks={1: "main .card:has-text('Export') .card-body"}),
            "On **Import / export CSV**, the **Export** box downloads a whole prefix or only some statuses.",
            Shot(None, login=RIPA, do=[*SEARCH, click("#sform button.btn-baak")], marks={2: "a[href^='/boraddo/export.csv']"}),
            "On **Search & book**, **Export** downloads exactly the numbers you found, with your filters and sort order.",
        ]),

    SOP("boraddo", "prefixes", "Add a number prefix and set approvers",
        "Create a number pool (e.g. prefix 09609 with 11-digit numbers) and choose who approves number changes.",
        perms=["boraddo.settings"], pages=["/boraddo/settings"], level="advanced",
        steps=[
            Shot("/boraddo/settings", do=[fill("input[name=prefix]", "0960912"), fill("input[name=length]", "11"),
                                          fill("form[action='/boraddo/settings/prefix'] input[name=name]", "ANS demo block")],
                 marks={1: "nav:/boraddo/settings", 2: "input[name=prefix]", 3: "input[name=length]",
                        4: "form[action='/boraddo/settings/prefix'] input[name=name]", 5: "form[action='/boraddo/settings/prefix'] button.btn-baak"},
                 then=[click("form[action='/boraddo/settings/prefix'] button.btn-baak"), wait(4000)]),
            "Open **Baak Boraddo → Prefixes & approvers**.",
            "Type the **Prefix**, e.g. `09609`.",
            "Type the full **Number length**, e.g. `11` (09609 + 6 digits).",
            "Give it a **Name** if you like.",
            "Click **Add prefix**. Every number of the pool is created as **Free**.",
            Shot("/boraddo/settings", marks={6: "#approversTa", 7: "#selfap", 8: "#mr", 9: "form[action='/boraddo/settings'] .card-footer button"}),
            "Under **Approval**, list the approvers: `role:Number Approver`, `group:…` or `email:…` (one per line, or pick and click **Add**).",
            "Choose whether an approver may approve **their own** request.",
            "Set the most numbers allowed in **one request**.",
            "Click **Save**.",
        ],
        tips=["At most 7 digits after the prefix per pool (10 million numbers).",
              "A prefix that has used numbers can only be removed by typing the prefix to confirm."],
        related=["api"]),

    SOP("boraddo", "api", "Pull numbers from an API automatically",
        "Fill or update number information from another system (e.g. the IPTSP numbers API) on a schedule.",
        perms=["boraddo.settings"], pages=["/boraddo/api"], level="advanced",
        steps=[
            Shot("/boraddo/api", marks={1: "nav:/boraddo/api", 2: ["main a:has-text('Add API source'), main button:has-text('Add API source')", "main a:has-text('IPTSP'), main button:has-text('IPTSP')"]}),
            "Open **Baak Boraddo → API sources**.",
            "Fill in the connection (URL, user / key, or paste a curl command; **IPTSP preset** fills the known API), "
            "map the fields, choose the schedule (*every X days at HH:MM*) and whether changes go **directly** or **for approval**. "
            "Click **Test** first, then **Save**. **Run now** starts a pull; it can be stopped and continued.",
        ]),
]
