"""Knowledge base: IlmAIS TeamFlow (module key shutro), tasks, tickets and workflow."""
from .model import SOP, Shot, check, click, fill, goto, js, select, wait  # noqa: F401

DEMO_PW = "DemoPass12345"
RIPA = ("ripa@baak.local", DEMO_PW)
APPROVER = ("approver@baak.local", DEMO_PW)   # Kamal Hossain, role Task Manager
TF = "#taskForm "
PICK_LEAD = ("(() => { const s = document.querySelector(\"#taskForm select[name=lead_id]\"); const o = [...s.options].find(o => /{}/.test(o.text)); "
             "if (o) { s.value = o.value; s.dispatchEvent(new Event('change', {bubbles: true})); } })()")
OPEN_TASK = [goto("/shutro"), click("#shTasks a:has-text('T-00001')")]
ST = "#stModal "
SH_ALL = ["shutro.view", "shutro.create", "shutro.edit", "shutro.delete", "shutro.update", "shutro.stakeholders", "shutro.settings"]


def new_task(stake, agenda, matrix, weight, lead, ref=""):
    return [goto("/shutro/tasks/new"), select(TF + "select[name=stakeholder]", stake), fill(TF + "input[name=agenda]", agenda),
            select(TF + "select[name=matrix]", matrix), select(TF + "select[name=weight]", weight), js(PICK_LEAD.replace("{}", lead)),
            fill(TF + "input[name=reference]", ref), click(TF + ".card-footer button")]


SOPS = [
    SOP("shutro", "stakeholders", "Add stakeholders (clients, partners)",
        "Every task belongs to a stakeholder. Keep the list here: type them in, import a CSV or pull them from an API.",
        perms=["shutro.stakeholders"], pages=["/shutro/stakeholders"],
        steps=[
            Shot("/shutro/stakeholders", do=[click("button[data-bs-target='#stModal']"), wait(400), fill(ST + "input[name=name]", "Acme Telecom Ltd"),
                                             fill(ST + "input[name=description]", "KAM: Rafiq, +880 1711 000000"),
                                             fill(ST + "input[name=description2]", "Rate 0.40 BDT/min")],
                 marks={1: ["nav:/shutro/stakeholders", "button[data-bs-target='#stModal']"], 2: ST + "input[name=name]",
                        3: [ST + "input[name=description]", ST + "input[name=description2]", ST + "input[name=description3]", ST + "input[name=description4]"],
                        4: ST + ".modal-footer .btn-baak"},
                 then=[click(ST + ".modal-footer .btn-baak"),
                       goto("/shutro/stakeholders"), click("button[data-bs-target='#stModal']"), wait(400),
                       fill(ST + "input[name=name]", "Bengal Bank PLC"), fill(ST + "input[name=description]", "Contact: IT desk"),
                       click(ST + ".modal-footer .btn-baak")]),
            "Open **IlmAIS TeamFlow → Stakeholders** and click **Add stakeholder**.",
            "Type the stakeholder's **Name**.",
            "Optional: up to four **Descriptions** (contact, rate, address …). They are copied into *Additional Information* of a new task.",
            "Click **Save**.",
            Shot("/shutro/stakeholders", marks={5: "button[data-bs-target='#stImport']", 6: "#srcForm"}),
            "Many at once: click **Import CSV** and choose a file with the columns `name, description, description2, description3, description4`.",
            "From another system: fill in **Add an API / curl source** below (paste a curl command or the URL), click **Test**, then **Save source**.",
        ],
        related=["add-task"]),

    SOP("shutro", "add-task", "Add a task",
        "Record a task or ticket with its stakeholder, agenda, priority, lead, dates and a reminder. The lead gets an email.",
        perms=["shutro.create"], pages=["/shutro/tasks/new"],
        steps=[
            Shot("/shutro/tasks/new", login=RIPA,
                 do=[select(TF + "select[name=stakeholder]", "Acme Telecom Ltd"), fill(TF + "input[name=agenda]", "Activate 50 SIP channels for call centre"),
                     select(TF + "select[name=matrix]", "1"), select(TF + "select[name=weight]", "4"), js(PICK_LEAD.replace("{}", "Ripa")),
                     js("(() => { const s = document.querySelector(\"#taskForm select[name='colead_ids[]']\"); "
                        "[...s.options].forEach(o => o.selected = /Kamal/.test(o.text)); s.dispatchEvent(new Event('change', {bubbles: true})); })()"),
                     fill(TF + "input[name=reference]", "TT-55120"),
                     fill(TF + "textarea[name=details]", "Customer wants the trunk live before Sunday. Check IP whitelist and number allotment.")],
                 marks={1: "nav:/shutro/tasks/new", 2: TF + "select[name=stakeholder]", 3: TF + "input[name=agenda]",
                        4: [TF + "select[name=status]", TF + "select[name=matrix]", TF + "select[name=weight]"], 5: [TF + "select[name=lead_id]", TF + "select[name='colead_ids[]']"],
                        6: [TF + "input[name=start_at] + input", TF + "input[name=deadline] + input", TF + "input[name=reminder_at] + input"]}),
            "Open **IlmAIS TeamFlow → New task**.",
            "Pick the **Stakeholder** (or *Else Other* and type a new one).",
            "Type the **Agenda**: what the task is about, in one line.",
            "Choose the **Status** (new tasks are *Pending*), the **Priority matrix** square (urgent / important) and the **Weight** 1–5.",
            "Pick the **Lead**: the person responsible. Optional: one or more **Co-Leads** (type a name in the search box above the list; click a person to pick, click again to remove). Lead and Co-Leads get the emails.",
            "Pick the **Start time**, **Deadline** and **Reminder** from the calendars. The reminder is set to **9 AM on the deadline** and moves with it when you change the deadline; set another time afterwards if you like.",
            Shot(None, login=RIPA, marks={7: [TF + "input[name=reference]", TF + "textarea[name=details]"], 8: "#shAddInfo", 9: "#shLeadOnly", 10: TF + ".card-footer button"},
                 then=[click(TF + ".card-footer button"),
                       *new_task("Bengal Bank PLC", "Renew SSL certificate of e-banking portal", "2", "3", "Kamal", "MAIL: cert expiry"),
                       *new_task("Acme Telecom Ltd", "Monthly CDR reconciliation", "3", "2", "Ripa"),
                       *new_task("Bengal Bank PLC", "Quarterly firewall review", "4", "1", "Kamal")]),
            "Optional: a **Reference** (ticket number, email subject) and the **Details**.",
            "**Additional Information** is filled from the stakeholder's descriptions; you may edit it.",
            "Only for a personal task: tick **Personal task: don't email teammates** and confirm the caution. Then only the Lead gets its emails and notifications. Leave it empty for team work.",
            "Click **Add task**.",
        ],
        result="The task gets a Taskid (e.g. **T-00001**) and appears on the dashboards. The lead gets an email (and a phone notification).",
        related=["update-task", "dashboard-widgets"]),

    SOP("shutro", "update-task", "Add an update to a task",
        "Write what happened and what is next. Every update is saved with the time and your name, and the lead and creator get an email.",
        perms=["shutro.update", "shutro.create"], pages=["/shutro/tasks/"],
        steps=[
            Shot(None, login=RIPA, do=OPEN_TASK, marks={1: "#updates button[data-upd-new]"}),
            "Open the task (click its Taskid on **My dashboard**) and click **Add update**.",
            Shot(None, login=RIPA, do=[*OPEN_TASK, click("#updates button[data-upd-new]"), wait(400),
                                       fill("#updModal textarea[name=body]", "IP 203.0.113.50 whitelisted on sip-01. Waiting for number allotment approval.")],
                 marks={2: "#updModal textarea[name=body]", 3: "#updModal .modal-footer .btn-baak, #updModal button.btn-baak"},
                 then=[click("#updModal button.btn-baak")]),
            "Type the update. To add a reference, click **Choose files** under the text (documents, images, screenshots), or copy a screenshot and press **Ctrl+V** inside the text box.",
            "Click **Save**.",
            Shot(None, login=RIPA, do=OPEN_TASK, marks={4: "#updates .card-body, #updates .list-group, #updates > div:nth-child(2)"}),
            "The update is listed with the time and your name; its files show under it (pictures as small previews, other files as buttons). Use **Edit** or **Delete** on it if you made a mistake; in **Edit** tick a file to remove it or add more.",
        ],
        tips=["Files are limited in size and number (default 10 MB each, 10 per save; a superadmin changes it in Shutro settings). The update email attaches the files you just added (up to 5 MB in total, bigger ones are only named; open the task for them)."],
        related=["edit-task"]),

    SOP("shutro", "edit-task", "Change a task's status, priority or lead",
        "Change any field of a task, e.g. mark it *Completed*. Everyone concerned gets an email with *previous → current* (only the Lead for a *personal task*).",
        perms=["shutro.edit", "shutro.create"], pages=["/shutro/tasks/"],
        steps=[
            Shot(None, login=RIPA, do=[*OPEN_TASK, select(TF + "select[name=status]", "progress")],
                 marks={1: TF + "select[name=status]", 2: [TF + "select[name=matrix]", TF + "select[name=lead_id]"], 3: TF + ".card-footer button"},
                 then=[click(TF + ".card-footer button")]),
            "Open the task and change the **Status** (Pending, In Progress, On Hold, Completed).",
            "Change anything else you need: priority, weight, lead, dates, details. A new lead gets the *new task* email. A new deadline moves the reminder to 9 AM of that day (you can change it).",
            "Click **Save**.",
            Shot(None, login=RIPA, do=OPEN_TASK, marks={4: "main .card:has-text('History')"}),
            "The **History** box keeps every change: who, when, previous value and new value.",
        ],
        tips=["You may edit tasks you created or lead; *edit any task* needs the Task Manager role.",
              "On the dashboard you can also drag a task card to another column to change its priority or status."]),

    SOP("shutro", "dashboard-widgets", "Arrange your task dashboard (widgets)",
        "Your own dashboard shows your tasks first and boards (widgets) of task cards in columns. Add, resize and sort them as you like.",
        perms=SH_ALL, pages=["/shutro"],
        steps=[
            Shot("/shutro", login=RIPA, marks={1: "nav:/shutro", 2: "#shCounters .sh-counter", 3: "#boards button[data-bs-target='#widgetModal']"}),
            "Open **IlmAIS TeamFlow → My dashboard**.",
            "The **counters** on top show how many tasks are open, overdue and so on. Click one to show only those tasks in the task list (click again for all).",
            "The **widgets** (boards) come first, the task list under them. Click **Add widget**.",
            Shot("/shutro", login=RIPA, do=[click("#boards button[data-bs-target='#widgetModal']"), wait(400),
                                             fill("#widgetModal input[name=title]", "My tasks by status"),
                                             select("#widgetModal select[name=group_by]", "status"), select("#widgetModal select[name=scope]", "mine")],
                 marks={4: "#widgetModal input[name=title]", 5: "#widgetModal select[name=group_by]", 6: ["#widgetModal select[name=sort]", "#widgetModal select[name=scope]", "#wDone"],
                        7: "#widgetModal .modal-footer .btn-baak"},
                 then=[click("#widgetModal .modal-footer .btn-baak")]),
            "Give the widget a **Title**.",
            "Choose **Columns by**: priority (the 4 Eisenhower squares), status, lead or stakeholder.",
            "Choose how cards are **sorted**, which **Tasks** (all you can see, or led by you) and whether to show completed ones.",
            "Click **Save**.",
            Shot("/shutro", login=RIPA, do=[js("document.querySelector('.sh-widget') && document.querySelector('.sh-widget').scrollIntoView({block:'start'})")],
                 marks={8: ".sh-widget:last-of-type", 9: ".sh-widget [data-widget-search]", 10: ".sh-widget [data-widget-sort]"}),
            "Drag the widget's bottom-right corner to make it bigger or smaller. **Drag a task card** to another column to change it.",
            "Type in the widget's **search box** to show only the matching cards (Taskid, agenda, stakeholder, lead…).",
            "Change the sort order from the widget's own drop-down; the pencil edits or removes the widget.",
            Shot("/shutro", login=RIPA, marks={11: "button[data-bs-target='#dashModal']"}),
            "Click **Customize** next to the counters.",
            Shot("/shutro", login=RIPA, do=[click("button[data-bs-target='#dashModal']"), wait(500), check("#doT")],
                 marks={12: "#dashModal .modal-body .row", 13: "#doT", 14: "#dashModal .modal-footer .btn-baak"}),
            "Tick the **counters** you want on top.",
            "Choose the **section order**: widgets first (default) or the task list first.",
            "Click **Save**. **Default** puts everything back.",
        ],
        result="Your layout is saved for you only.",
        related=["matrix", "start/dashboard-widgets"]),

    SOP("shutro", "matrix", "Prioritise with the Eisenhower matrix",
        "See all tasks in four squares: Urgent & Important, Urgent & Less Important, Important & Less Urgent, Less Important & Less Urgent.",
        perms=SH_ALL, pages=["/shutro/matrix"],
        steps=[
            Shot("/shutro/matrix", login=RIPA, marks={1: "nav:/shutro/matrix", 2: "main .btn-group", 3: ".sh-matrix"}),
            "Open **IlmAIS TeamFlow → Eisenhower matrix**.",
            "Choose **All tasks** or **My tasks**, and whether to show completed ones.",
            "Do the top-left square first. **Drag** a card to another square to change its priority.",
        ]),

    SOP("shutro", "reminder", "Handle a task reminder",
        "At the reminder time a box pops up on any portal page (and on your phone) for the tasks you lead.",
        perms=SH_ALL, pages=["/shutro"],
        steps=[
            Shot("/shutro", login=RIPA, do=[("mock_reminder",), goto("/shutro"), wait(2500)],
                 marks={1: ".modal.show .modal-body", 2: ".modal.show [data-act=complete]", 3: ".modal.show .input-group"}),
            "The **Reminder** box shows the Taskid, agenda, stakeholder, start and deadline. Click the Taskid to open the task.",
            "Click **Complete** if the task is done: its status becomes *Completed* and the email goes out.",
            "Or pick a time, from 5 minutes to 14 days (15 min is preselected), and click **Postpone**: the box comes back then.",
        ],
        tips=["Closing the box with ✕ asks again in 5 minutes.",
              "On the phone the reminder comes as a notification of the ilmGRID app."]),

    SOP("shutro", "email-settings", "Choose who gets task emails, and scheduled task lists",
        "Switch each email (new task, update, change, completed, reminder) on or off, add Cc / Bcc, edit subjects and intros, "
        "and send task lists on a schedule.",
        perms=["shutro.settings"], pages=["/shutro/settings"], level="advanced",
        steps=[
            Shot("/shutro/settings", marks={1: "nav:/shutro/settings", 2: "input[name=mail_from]", 3: "main table tbody tr:first-child",
                                            4: "main form .card-footer .btn-baak"}),
            "Open **IlmAIS TeamFlow → Emails & schedules**.",
            "Optional: a separate **From** address and subject prefix for task emails.",
            "For each event: tick **on**, add **Cc / Bcc**, change the **subject** (placeholders like `{taskid}`, `{lead}`) and the intro text, "
            "and choose who also gets a bell / phone notification.",
            "Click **Save email settings**.",
            Shot("/shutro/settings", do=[js("document.querySelector('form[action=\"/shutro/digests\"]').scrollIntoView({block:'start'})")],
                 marks={5: "form[action='/shutro/digests'] input[name=name]", 6: "form[action='/shutro/digests'] input[name=to]",
                        7: "form[action='/shutro/digests'] input[name=at_time]"}),
            "Under **New scheduled email**, give it a **Name** (e.g. *Morning open tasks*) …",
            "… the **To** addresses (and Cc / Bcc), which leads, stakeholders and statuses to include …",
            "… and the days and time **At** which it is sent. Click **Save**.",
        ]),
]
