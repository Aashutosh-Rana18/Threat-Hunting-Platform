# Integration test guide

Start with the [dashboard walkthrough and automated checks](../../README.md#how-to-test-with-a-sample-alert). Test-Platform.ps1 supplies credentials to the synthetic demo and API checks. They run against the sentinelhunt-demo project and its private test database.

## Additional scenarios

These are independent lab exercises. Review each scenario and its dependencies before running it. Never target a shared deployment.

- lab.py defines the local API, Compose project, test enrollment and result directory. Scripts using it expect THAP_TOKEN in the process environment from the development-only make_test_token.py helper. Never print the value.
- desktop.py uses Playwright with Microsoft Edge. Browser and report cases may also require pypdf. Several checks require a populated lab or a preceding scenario's output.
- Windows-Inventory.ps1 and the restore scripts support authorized Windows experiments. Elevated cases require a saved inventory and explicit permission for every temporary system change. They are separate from normal startup.
- Outage scenarios stop or restart demo containers. Run them individually. R07.py is a separate long-running observer. Keep interruptions and load tests outside its observation window.
- perf.py creates temporary, private Compose projects and reconciles synthetic data. The large database fixture requires sufficient free disk space. Review the workload before starting it.
- backup_restore.py compares a test database with a temporary restored copy. The Windows-protected archive stays in the private working directory.
- A04.py requires a locally trained model before testing offline behavior. Model training utilities use separately supplied CSV inputs. Generated models, datasets and replay outputs stay local.

Test results, endpoint data, credentials, database archives and machine inventories are excluded from version control. Keep generated artifacts private.
