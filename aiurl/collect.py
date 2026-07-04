import pandas as pd, re
from urllib.parse import urlparse

FREE_PLATFORMS = {
    'weebly.com','weeblysite.com','wixsite.com','blogspot.com','wordpress.com',
    'blogger.com','tumblr.com','000webhostapp.com','pages.dev','netlify.app',
    'vercel.app','github.io','gitlab.io','glitch.me','replit.app',
    'web.app','firebaseapp.com','framer.app','webflow.io','cargo.site','carrd.co',
}
BRAND_KW = ['paypal','google','facebook','amazon','apple','microsoft','netflix',
            'instagram','dropbox','chase','dhl','fedex','linkedin','twitter',
            'youtube','whatsapp','telegram','discord','tiktok','shopee','lazada',
            'ebay','roblox','steam','coinbase','binance','vietcombank','bidv','momo']
SUSP_WORDS = ['login','secure','signin','account','verify','update','confirm',
              'banking','wallet','password']

def get_netloc(url):
    try: return __import__('urllib.parse',fromlist=['urlparse']).urlparse(str(url)).netloc.lower()
    except: return ''

def get_path(url):
    try: return __import__('urllib.parse',fromlist=['urlparse']).urlparse(str(url)).path.lower()
    except: return ''

df = pd.read_csv('web_features_v12.csv', low_memory=False)
urls = df['url'].astype(str)
netlocs = urls.apply(get_netloc)
paths   = urls.apply(get_path)
fp      = df['is_free_platform'].fillna(0).astype(int)

df['fp_subdomain_brand']      = (fp * netlocs.apply(lambda n: int(any(b in n for b in BRAND_KW)))).astype(int)
df['fp_subdomain_susp']       = (fp * netlocs.apply(lambda n: int(any(w in n for w in SUSP_WORDS)))).astype(int)
df['fp_subdomain_len']        = (fp * netlocs.apply(lambda n: int(len(n.split('.')[0]) > 20))).astype(int)
df['fp_path_brand']           = (fp * paths.apply(lambda p: int(any(b in p for b in BRAND_KW)))).astype(int)
df['fp_has_login_form']       = (fp * df.get('has_login_form', 0)).astype(int)
df['fp_has_password']         = (fp * df.get('has_password_field', 0)).astype(int)
df['fp_brand_in_content']     = (fp * df.get('brand_impersonation_score', 0).clip(upper=1)).astype(int)
df['url_hyphen_count']        = urls.apply(lambda u: get_netloc(u).count('-'))
df['url_digit_ratio']         = urls.apply(lambda u: round(sum(c.isdigit() for c in get_netloc(u))/max(len(get_netloc(u)),1),4))
df['url_has_random_subdomain']= urls.apply(lambda u: int(len(get_netloc(u).split('.')[0])>12 and sum(c.isdigit() for c in get_netloc(u).split('.')[0])>3))

df.to_csv('web_features_v12.csv', index=False)
print('Done:', df.shape)