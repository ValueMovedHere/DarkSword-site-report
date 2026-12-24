URLScan public search snapshots collected 2026-12-24 (UTC)

Each file is the raw JSON response from https://urlscan.io/api/v1/search/?q=<query>&size=100
(some queried with size=1000, which returned only the newest 100 records; has_more was false in the API response).

File                                                  Query
weifile-channel-urls-2026-12-24.json                  filename:weifile.html AND page.url:channel
weifile-title-urls-2026-12-24.json                    filename:weifile.html AND page.title:weifile
jin2-delivery-host-2026-12-24.json                    domain:jx9adrpc5z8094di7.net
azure-apim-pe_worker-2026-12-24.json                  filename:pe_worker.js AND domain:aeg-apim-prd-001.azure-api.net
pe_worker-filename-2026-12-24.json                    filename:pe_worker.js
solidgatedomain-rce_loader-2026-12-24.json            filename:rce_loader.js AND domain:solidgatedomain.com
dzhkfz-scan-99re-2026-12-24.json                      domain:dzhkfz.cn
wtyubz-scan-zgg77-2026-12-24.json                     domain:wtyubz.top
kfsdljlows-search-2026-12-24.json                     domain:kfsdljlows.com (0 results)

Notes:
- URLScan search results only cover recent scans (the API reported search_date_limit_days=30). Older scans are not included.
- The result-detail API (/api/v1/result/<uuid>/) returned HTTP 403 'You're not logged in!' without an account. The analysis therefore uses search metadata and direct HTTP GETs of the public pages, not URLScan request/response bodies.
- Some query results are large and contain unrelated sites. The direct evidence used for the body-replacement/iframe mapping is in 2/delivery-mapping-2026-12-24.txt.
