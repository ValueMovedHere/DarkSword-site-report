import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from backend_httpcol import Collector

OUT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
c = Collector(OUT, 'backend', resume=True)

def R(name, url, **kw):
    print('REQ', name, url, flush=True)
    rec = c.request(name, url, follow=False, timeout=40, connect_timeout=10, **kw)
    h = rec['hops'][-1]
    print('  ->', h['status'], h['remote_ip'], h['size'], h['stderr'][:100], flush=True)
    return rec

# admin-main.hsykfz.cn (Gin-Vue-Admin build A)
R('admin-main-hsykfz-asset-index-js', 'https://admin-main.hsykfz.cn/assets/087AC4D233B64EB0index.DG2GdEDd.js', max_filesize=12000000)
R('admin-main-hsykfz-asset-index-css', 'https://admin-main.hsykfz.cn/assets/087AC4D233B64EB0index.CdXrMnPY.css', max_filesize=5000000)
R('admin-main-hsykfz-asset-polyfills', 'https://admin-main.hsykfz.cn/assets/087AC4D233B64EB0polyfills-legacy.Cmke2Uj4.js', max_filesize=5000000)
R('admin-main-hsykfz-asset-index-legacy', 'https://admin-main.hsykfz.cn/assets/087AC4D233B64EB0index-legacy.aQG_MH4j.js', max_filesize=12000000)

# admin-main.shebvb.cn (Gin-Vue-Admin build B)
R('admin-main-shebvb-asset-index-js', 'https://admin-main.shebvb.cn/assets/087AC4D233B64EB0index.Ccgb_cGM.js', max_filesize=12000000)
R('admin-main-shebvb-asset-index-css', 'https://admin-main.shebvb.cn/assets/087AC4D233B64EB0index.CdXrMnPY.css', max_filesize=5000000)
R('admin-main-shebvb-asset-index-legacy', 'https://admin-main.shebvb.cn/assets/087AC4D233B64EB0index-legacy.BsyNvpoI.js', max_filesize=12000000)

# admin-sh-a.hsykfz.cn (Vue "后台管理" build)
R('admin-sh-a-hsykfz-config-js', 'https://admin-sh-a.hsykfz.cn/tsdd-config.js', max_filesize=2000000)
R('admin-sh-a-hsykfz-asset-index-js', 'https://admin-sh-a.hsykfz.cn/static/js/index-3fd1219c.js', max_filesize=12000000)
R('admin-sh-a-hsykfz-asset-vue-js', 'https://admin-sh-a.hsykfz.cn/static/js/vue-85c3a2bb.js', max_filesize=12000000)
R('admin-sh-a-hsykfz-asset-style-css', 'https://admin-sh-a.hsykfz.cn/static/css/style-db754563.css', max_filesize=5000000)
R('admin-sh-a-hsykfz-asset-logo-png', 'https://admin-sh-a.hsykfz.cn/logo.png', max_filesize=2000000)

# admin-sh-a.shebvb.cn (config may differ)
R('admin-sh-a-shebvb-config-js', 'https://admin-sh-a.shebvb.cn/tsdd-config.js', max_filesize=2000000)
R('admin-sh-a-shebvb-asset-index-js', 'https://admin-sh-a.shebvb.cn/static/js/index-3fd1219c.js', max_filesize=12000000)
R('admin-sh-a-shebvb-asset-vue-js', 'https://admin-sh-a.shebvb.cn/static/js/vue-85c3a2bb.js', max_filesize=12000000)
R('admin-sh-a-shebvb-asset-style-css', 'https://admin-sh-a.shebvb.cn/static/css/style-db754563.css', max_filesize=5000000)
R('admin-sh-a-shebvb-asset-logo-png', 'https://admin-sh-a.shebvb.cn/logo.png', max_filesize=2000000)

# file-sh-a MinIO Console static assets on the redirect target port 9001
R('file-sh-a-hsykfz-minio-main-js', 'http://file-sh-a.hsykfz.cn:9001/static/js/main.bb7c7604.js', max_filesize=12000000)
R('file-sh-a-hsykfz-minio-main-css', 'http://file-sh-a.hsykfz.cn:9001/static/css/main.e60e4760.css', max_filesize=5000000)
R('file-sh-a-hsykfz-minio-manifest', 'http://file-sh-a.hsykfz.cn:9001/manifest.json', max_filesize=1000000)
R('file-sh-a-shebvb-minio-main-js', 'http://file-sh-a.shebvb.cn:9001/static/js/main.bb7c7604.js', max_filesize=12000000)
R('file-sh-a-shebvb-minio-manifest', 'http://file-sh-a.shebvb.cn:9001/manifest.json', max_filesize=1000000)

c.close()
print('DONE', c.utcnow(), 'total_requests=', c.seq)
