app_name = "chaotic_erpnext"
app_title = "Chaotic Hardware Authentication"
app_publisher = "Chaotic Team"
app_description = "Password proof (zkSNARK) and TPM boot-state check for ERPNext sign-in"
app_email = "admin@example.com"
app_license = "mit"

# The sign-in pages (/login, /chaotic-devices) load their own scripts;
# nothing is added to the desk and no fields are added to User.

# Sign-in used to live on its own page.
website_redirects = [{"source": "/chaotic-auth", "target": "/login"}]

# {{ asset_version('js/chaotic.js') }} in those pages gives each file a URL that
# changes with its content, so browsers never run a stale cached copy.
jinja = {"methods": ["chaotic_erpnext.utils.asset_version"]}
