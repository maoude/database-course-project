# Database project

**Read the assignment first:** [Database course project.pdf](Database%20course%20project.pdf)

## Get the starter

One student in each group does this once:

1. Sign in to GitHub, click **Use this template** at the top of this page, then **Create a new repository**.
2. Add your two teammates as collaborators in Settings. If the repository is private, add the instructor too.
3. Each student runs `git clone` with the address of your new repository.

You can also click **Code**, then **Download ZIP**, and follow the setup steps in the PDF.

## Before you start

Fill in `project.json` first. Student 1 works in `module1`, student 2 in `module2`, student 3 in `module3`.
`git_email` is the address your commits use (`git config user.email`).
`sensitive_column` is written as `table.column`.
Do not change the `checker` or `.github` folders: the instructor uses his own copy.

## See your result on GitHub
Push, then open the Actions tab. The log lists every check as PASS or FAIL, with the reason.
A red cross means that some checks still fail, which is normal until you finish.

## Run the same check on your computer
You need Docker Desktop and Python. In PowerShell:

```powershell
$env:CHECK_DB_PASSWORD = "disposable"
docker run -d --name dbcheck -e POSTGRES_PASSWORD=disposable -p 127.0.0.1:54330:5432 pgvector/pgvector:pg18
pip install "psycopg[binary]"
python checker/check.py .
```

Each check starts from an empty database and runs your files in this order:
`shared/1_roles`, then `1_tables`, `2_nosql_ai`, `3_code`, `4_security`, `5_data` of each module, then `shared/2_links` and `shared/3_process`.
Each file runs as one transaction: if one statement fails, nothing in that file is saved.
Files contain SQL only, not psql commands such as `\c` or `\i`.
