# Shell-company `beian.*` template comparison — 2026-12-25T16:01Z

Method: unauthenticated HTTPS GET of `https://beian.<domain>/` with desktop Chrome UA; HTTP 200 for all 7. No JS executed.

| Host | Company shown | ICP filing shown | Address shown | Bytes | Title |
| --- | --- | --- | --- | --- | --- |
| beian.dzhkfz.cn | 随州市东健电子商务有限公司 | 鄂ICP备2025164968号-1 | 湖北省武汉经开万达广场3期3栋12层12室（CT-1613号） | 8584 | 随州市东健电子商务有限公司 - 公司介绍 |
| beian.hsykfz.cn | 武汉市莱昌奕商贸有限公司 | 鄂ICP备2025125483号-1 | same CT-1613 address | 8566 | 武汉市莱昌奕商贸有限公司 - 公司介绍 |
| beian.shebvb.cn | 武汉市佳林弘商贸有限公司 | 鄂ICP备2025106071号-5 | same CT-1613 address | 8566 | 武汉市佳林弘商贸有限公司 - 公司介绍 |
| beian.wewrt.top | 湖北省姜景莎科技有限公司 | 鄂ICP备2026012277号-1 | same CT-1613 address | 8566 | 湖北省姜景莎科技有限公司 - 公司介绍 |
| beian.wtyubz.top | 天津市余建科技有限公司 | 津ICP备2023008896号-12 | same CT-1613 address | 8549 | 天津市余建科技有限公司 - 公司介绍 |
| beian.zxcmnbd.top | 武汉市宏泽凯商贸有限公司 | 鄂ICP备2025155361号-1 | same CT-1613 address | 8566 | 武汉市宏泽凯商贸有限公司 - 公司介绍 |
| beian.ajhsftee.top | 武汉市松理鸥涯贸易有限公司 | 鄂ICP备2025167448号-1 | same CT-1613 address | 8584 | 武汉市松理鸥涯贸易有限公司 - 公司介绍 |

All seven pages use the identical 8.5 KB HTML/CSS template and the same boilerplate copy (digital services/software/design/advertising; '本页面用于网站备案信息展示及企业基础信息介绍'), differing only in company name and ICP number. Every page displays the same address, `湖北省武汉经开万达广场3期3栋12层12室（CT-1613号）`, including the Tianjin-registered `wtyubz.top` company and the newly observed `武汉市松理鸥涯贸易有限公司` on `beian.ajhsftee.top`.

Key new observation: `beian.ajhsftee.top` now resolves to `95.40.1.80` (AWS ap-east-1 Hong Kong, PTR `ec2-95-40-1-80.ap-east-1.compute.amazonaws.com`; 22 OpenSSH 9.6p1 Ubuntu, 80/443 nginx; LE YR1 cert for `beian.ajhsftee.top`, issued 2026-12-06T23:29:48Z, serial `0524136AEE19CA24A4094CFA6A7C94C35A4E`). The repo snapshot on 2026-12-24 had no A record for this host; old repo diagrams listed `95.40.1.80` as an AWS Hong Kong carrier IP. It now hosts the same beian template.

Raw evidence: `3/evidence/opsec/beian/*.html`; `3/evidence/opsec/ajhsftee/`.

Interpretation: the shared template, shared contact address and shared secretary code `CT-1613` are a strong **stable attribution bridge** across the `.cn`/`.top` shell-company cluster. The ICP registrations cannot be taken as proof of the actual operator's legal identity; the shared address/agency pattern suggests batch registration/agency management. This corroborates the repository's earlier observation of a shared registrant email/NS cluster and extends it to `ajhsftee.top` and the newly seen `武汉市松理鸥涯贸易有限公司`.