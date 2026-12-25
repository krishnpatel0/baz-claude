# dork_library: code search

Reference material for the `dork_library` skill, moved out of SKILL.md unchanged.

## 2. Code search (GitHub, GitLab, Sourcegraph)

Scope every pattern with `{scope}`: `org:{brand}`, a user, or `"{domain}"`
on GitHub; `"{domain}"` or `repo:` on Sourcegraph (add `patterntype:regexp`
for the regex forms). The secret pattern alone returns the whole internet;
the scope is what makes it the target's. Exclude noisy repos with `-repo:`.
Validate with `secret_validation` (one read-only call).

### AWS, GCP, Azure and cloud

| Query | Finds | Next |
|---|---|---|
| `{scope} AKIA` | AWS access key IDs | pair with secret nearby, validate, stop |
| `{scope} "aws_secret_access_key"` | AWS secret in config | validate, stop |
| `{scope} "AWS_SECRET_ACCESS_KEY" filename:.env` | env-file keys | validate, stop |
| `{scope} filename:credentials aws_access_key_id` | copied `~/.aws/credentials` | validate, stop |
| `{scope} "ASIA" "aws_session_token"` | temporary AWS credentials | note expiry, stop |
| `{scope} "amazonaws.com" "X-Amz-Signature"` | pre-signed URLs | check expiry |
| `{scope} "-----BEGIN" "iam" "aws"` | key files near IAM context | validate, stop |
| `{scope} "type": "service_account" "private_key"` | GCP service-account JSON | validate read-only, stop |
| `{scope} "client_email" "private_key_id"` | same, key-order variant | same |
| `{scope} "AIza" extension:js` | Google API keys in code | test restrictions, stop |
| `{scope} "AIza" filename:google-services.json` | Firebase/Android keys | test restrictions |
| `{scope} "ya29." OR "1//0"` | Google OAuth access and refresh tokens | validate once, stop |
| `{scope} "GOOGLE_APPLICATION_CREDENTIALS"` | pointers to key files | search the filename |
| `{scope} "AccountKey=" "DefaultEndpointsProtocol=https"` | Azure storage connection strings | validate, stop |
| `{scope} "SharedAccessSignature=" OR "sv=20" "sig="` | Azure SAS | check scope, stop |
| `{scope} "AZURE_CLIENT_SECRET" OR "azure_client_secret"` | Azure SP secrets | validate, stop |
| `{scope} "tenantId" "clientSecret" "subscriptionId"` | Azure service principal JSON | validate, stop |
| `{scope} "DOCKER_AUTH_CONFIG" OR "docker/config.json" "auth"` | registry auth | validate, stop |
| `{scope} filename:terraform.tfstate` | tfstate with secrets | read, stop |
| `{scope} filename:.tfvars password` | terraform variable secrets | read, stop |
| `{scope} "DO_API_TOKEN" OR "dop_v1_"` | DigitalOcean tokens | validate, stop |
| `{scope} "CF_API_TOKEN" OR "CLOUDFLARE_API_KEY" OR "CF_API_KEY"` | Cloudflare credentials | validate, stop |
| `{scope} "HEROKU_API_KEY" OR "heroku_api_key"` | Heroku API keys | validate, stop |
| `{scope} "ALIBABA_CLOUD_ACCESS_KEY" OR "LTAI"` | Alibaba keys | validate, stop |

### Source control, CI/CD and registries

| Query | Finds | Next |
|---|---|---|
| `{scope} "ghp_" OR "gho_" OR "ghs_" OR "github_pat_"` | GitHub tokens | validate scopes, stop |
| `{scope} "GITHUB_TOKEN" OR "GH_TOKEN" OR "GITHUB_PAT"` | token variable names | find value, validate, stop |
| `{scope} "glpat-"` | GitLab PATs | validate, stop |
| `{scope} "GITLAB_TOKEN" OR "CI_JOB_TOKEN" OR "GITLAB_PRIVATE_TOKEN"` | GitLab tokens | validate, stop |
| `{scope} "BITBUCKET_APP_PASSWORD" OR "bitbucket" "app_password"` | Bitbucket app passwords | validate, stop |
| `{scope} filename:.git-credentials` | stored git creds | validate, stop |
| `{scope} "https://" "@github.com" filename:.gitconfig OR filename:config` | creds in remote URLs | validate, stop |
| `{scope} "NPM_TOKEN" OR "npm_" "_authToken"` | npm tokens | validate read-only, stop |
| `{scope} filename:.npmrc "_auth"` | npm registry auth | validate, stop |
| `{scope} filename:.pypirc password` | PyPI upload credentials | validate, stop |
| `{scope} "pypi-AgEIcHlwaS5vcmc"` | PyPI API tokens | validate, stop |
| `{scope} "RUBYGEMS_API_KEY" OR "rubygems_"` | RubyGems keys | validate, stop |
| `{scope} "CIRCLE_TOKEN" OR "CIRCLECI_API_TOKEN"` | CircleCI tokens | validate, stop |
| `{scope} "TRAVIS_TOKEN" OR "travis" "api_token"` | Travis tokens | validate, stop |
| `{scope} "JENKINS_API_TOKEN" OR "JENKINS_PASSWORD" OR "jenkins" "apiToken"` | Jenkins creds | validate, stop |
| `{scope} "SONAR_TOKEN" OR "sonar.login"` | SonarQube tokens | validate read-only, stop |
| `{scope} "ARTIFACTORY_API_KEY" OR "ARTIFACTORY_PASSWORD" OR "AKCp8"` | Artifactory keys ($15,000 pattern) | validate, stop |
| `{scope} "NEXUS_PASSWORD" OR "sonatype" "password" filename:settings.xml` | Nexus creds | validate, stop |
| `{scope} "CODECOV_TOKEN" OR "COVERALLS_REPO_TOKEN"` | coverage upload tokens | record, low impact |
| `{scope} "SNYK_TOKEN" OR "SEMGREP_APP_TOKEN"` | scanner tokens | validate, stop |
| `{scope} "DOCKERHUB_TOKEN" OR "DOCKER_PASSWORD" OR "dckr_pat_"` | Docker Hub tokens | validate, stop |
| `{scope} "TF_VAR_" "password" OR "TFE_TOKEN" OR "atlasv1."` | Terraform Cloud tokens | validate, stop |
| `{scope} "VAULT_TOKEN" OR "hvs." OR "s.[A-Za-z0-9]{24}"` | Vault tokens | validate once, stop |
| `{scope} "KUBECONFIG" OR "client-certificate-data" OR "client-key-data"` | kubeconfig files | read server URL, stop |
| `{scope} filename:.kube/config` | kubeconfig | same |
| `{scope} "ANSIBLE_VAULT_PASSWORD" OR filename:vault_pass` | Ansible vault password | record, stop |
| `{scope} "$ANSIBLE_VAULT;"` | Ansible vault blobs | note |
| `{scope} path:.github/workflows "secrets." "echo"` | workflows that echo secrets | review for leak or injection |
| `{scope} path:.github/workflows "pull_request_target" "checkout"` | pwn-request workflow class | review, report with PoC |
| `{scope} path:.github/workflows "${{ github.event"` | script injection sinks | review |
| `{scope} filename:Jenkinsfile "password" OR "credentials("` | Jenkins pipeline secrets | read, validate |
| `{scope} filename:.travis.yml "secure:" OR "env:"` | CI env secrets | read, validate |
| `{scope} filename:.gitlab-ci.yml "password" OR "token"` | GitLab CI secrets | read, validate |
| `{scope} filename:buildspec.yml OR filename:cloudbuild.yaml "key"` | cloud build secrets | read, validate |

### Payment, messaging and SaaS APIs

| Query | Finds | Next |
|---|---|---|
| `{scope} "sk_live_"` | Stripe live secret keys | validate read-only, stop |
| `{scope} "rk_live_"` | Stripe restricted keys | validate, stop |
| `{scope} "whsec_"` | Stripe webhook secrets | record, stop |
| `{scope} "SQUARE_ACCESS_TOKEN" OR "EAAA"` | Square tokens | validate, stop |
| `{scope} "PAYPAL_CLIENT_SECRET" OR "paypal" "client_secret"` | PayPal secrets | validate, stop |
| `{scope} "BRAINTREE_PRIVATE_KEY" OR "braintree" "private_key"` | Braintree keys | validate, stop |
| `{scope} "ADYEN_API_KEY" OR "AQE"` | Adyen keys | validate, stop |
| `{scope} "RAZORPAY_KEY_SECRET" OR "rzp_live_"` | Razorpay live keys | validate, stop |
| `{scope} "SG." "SENDGRID_API_KEY"` | SendGrid keys | validate scope, stop |
| `{scope} "MAILGUN_API_KEY" OR "key-" "mailgun"` | Mailgun keys | validate, stop |
| `{scope} "MAILCHIMP_API_KEY" OR "-us" "mailchimp"` | Mailchimp keys | validate, stop |
| `{scope} "POSTMARK_API_TOKEN" OR "X-Postmark-Server-Token"` | Postmark tokens | validate, stop |
| `{scope} "SPARKPOST_API_KEY" OR "AWS_SES_SECRET"` | mail provider creds | validate, stop |
| `{scope} "TWILIO_AUTH_TOKEN" OR "TWILIO_ACCOUNT_SID" "AC"` | Twilio credentials | validate, stop |
| `{scope} "SK" "twilio" "api_key_secret"` | Twilio API keys | validate, stop |
| `{scope} "xoxb-" OR "xoxp-" OR "xoxa-" OR "xoxs-"` | Slack tokens | validate, stop |
| `{scope} "hooks.slack.com/services/"` | Slack webhooks | note, do not post |
| `{scope} "discord.com/api/webhooks/" OR "DISCORD_BOT_TOKEN"` | Discord webhooks and bots | note, do not post |
| `{scope} "TELEGRAM_BOT_TOKEN" OR "api.telegram.org/bot"` | Telegram bot tokens | validate getMe, stop |
| `{scope} "OPENAI_API_KEY" OR "sk-proj-"` | OpenAI keys | validate list-models, stop |
| `{scope} "ANTHROPIC_API_KEY" OR "sk-ant-"` | Anthropic keys | validate, stop |
| `{scope} "HUGGINGFACE_TOKEN" OR "hf_" "HF_TOKEN"` | Hugging Face tokens | validate whoami, stop |
| `{scope} "PINECONE_API_KEY" OR "REPLICATE_API_TOKEN" OR "COHERE_API_KEY"` | AI vendor keys | validate, stop |
| `{scope} "DATADOG_API_KEY" OR "DD_API_KEY" OR "DD_APP_KEY"` | Datadog keys | validate, stop |
| `{scope} "NEW_RELIC" "LICENSE_KEY" OR "NRAK-"` | New Relic keys | validate, stop |
| `{scope} "SENTRY_AUTH_TOKEN" OR "sntrys_"` | Sentry tokens | validate, stop |
| `{scope} "ROLLBAR_ACCESS_TOKEN" OR "BUGSNAG_API_KEY"` | error-tracker tokens | validate, stop |
| `{scope} "PAGERDUTY" "token" OR "OPSGENIE_API_KEY"` | alerting tokens | validate, stop |
| `{scope} "ALGOLIA_ADMIN_KEY" OR "algolia" "adminKey"` | Algolia admin key | validate, stop |
| `{scope} "MAPBOX_SECRET" OR "sk.eyJ"` | Mapbox secret tokens | validate, stop |
| `{scope} "SHOPIFY_API_SECRET" OR "shpat_" OR "shpss_"` | Shopify tokens | validate, stop |
| `{scope} "ZENDESK_API_TOKEN" OR "zendesk" "api_token"` | Zendesk tokens | validate, stop |
| `{scope} "HUBSPOT" "pat-na1-" OR "HUBSPOT_API_KEY"` | HubSpot tokens | validate, stop |
| `{scope} "SALESFORCE" "client_secret" OR "SF_PASSWORD" OR "SFDC_TOKEN"` | Salesforce creds | validate, stop |
| `{scope} "JIRA_API_TOKEN" OR "ATLASSIAN_API_TOKEN" OR "ATATT3"` | Atlassian tokens | validate, stop |
| `{scope} "NOTION_TOKEN" OR "secret_" "notion"` | Notion integrations | validate, stop |
| `{scope} "LINEAR_API_KEY" OR "lin_api_"` | Linear keys | validate, stop |
| `{scope} "AIRTABLE_API_KEY" OR "pat" "airtable"` | Airtable tokens | validate, stop |
| `{scope} "OKTA_API_TOKEN" OR "okta" "SSWS"` | Okta API tokens | validate, stop |
| `{scope} "AUTH0_CLIENT_SECRET" OR "auth0" "client_secret"` | Auth0 secrets | validate, stop |
| `{scope} "FIREBASE_SERVICE_ACCOUNT" OR "firebase" "private_key"` | Firebase admin credentials | validate, stop |
| `{scope} "SUPABASE_SERVICE_ROLE_KEY" OR "service_role"` | Supabase service role (bypasses RLS) | validate, stop |
| `{scope} "MONGODB_URI" OR "mongodb+srv://"` | Mongo connection strings | reachability only, stop |
| `{scope} "postgres://" OR "postgresql://" ":@"` | Postgres URLs with creds | reachability only, stop |
| `{scope} "mysql://" OR "jdbc:mysql" "password"` | MySQL URLs | reachability only, stop |
| `{scope} "redis://" ":@" OR "REDIS_PASSWORD"` | Redis URLs | reachability only, stop |
| `{scope} "amqp://" OR "AMQP_URL" OR "RABBITMQ_PASSWORD"` | broker URLs | reachability only, stop |
| `{scope} "jdbc:sqlserver" OR "Server=" "Password="` | MSSQL strings | reachability only, stop |
| `{scope} "smtp" "SMTP_PASSWORD" OR "MAIL_PASSWORD"` | SMTP credentials | validate, stop |
| `{scope} "ftp://" ":@" OR "FTP_PASSWORD" OR "SFTP_PASSWORD"` | FTP credentials | validate, stop |
| `{scope} "LDAP_BIND_PASSWORD" OR "ldap://" "bindpw"` | LDAP bind creds | validate, stop |

### Crypto material, JWTs and app secrets

| Query | Finds | Next |
|---|---|---|
| `{scope} "BEGIN RSA PRIVATE KEY" OR "BEGIN OPENSSH PRIVATE KEY"` | private keys | identify use, stop |
| `{scope} "BEGIN EC PRIVATE KEY" OR "BEGIN PRIVATE KEY" OR "BEGIN ENCRYPTED PRIVATE KEY"` | other key formats | same |
| `{scope} extension:pem private` | PEM files | same |
| `{scope} extension:p12 OR extension:pfx OR extension:jks OR extension:keystore` | keystores | record, stop |
| `{scope} filename:id_rsa OR filename:id_ed25519` | SSH keys | same |
| `{scope} "JWT_SECRET" OR "jwtSecret" OR "jwt.secret"` | JWT signing secrets | test forging on your own token only |
| `{scope} "SECRET_KEY_BASE" OR "SECRET_KEY" filename:.env` | framework secrets | record, stop |
| `{scope} "APP_KEY=base64:"` | Laravel app key | record, stop |
| `{scope} "SESSION_SECRET" OR "COOKIE_SECRET"` | session signing secrets | record, stop |
| `{scope} "ENCRYPTION_KEY" OR "AES_KEY" OR "CRYPTO_KEY"` | symmetric keys | record, stop |
| `{scope} "client_secret" "client_id" extension:json` | OAuth app credentials | validate, stop |
| `{scope} "OAUTH_CLIENT_SECRET" OR "CLIENT_SECRET" filename:.env` | OAuth secrets | validate, stop |
| `{scope} "BASIC_AUTH" OR "Authorization: Basic"` | hard-coded basic auth | decode, validate, stop |
| `{scope} "Authorization: Bearer ey"` | hard-coded JWTs | check exp, validate, stop |
| `{scope} "eyJhbGciOi" extension:js OR extension:json` | JWTs in files | check exp, stop |
| `{scope} "api_key" OR "apikey" OR "api-key" "X-API-Key"` | generic API keys | validate against the target API |
| `{scope} "x-{brand}-key" OR "X-{brand}-Token"` | the target's own key headers | validate, stop |
| `{scope} "{domain}" "password" extension:py OR extension:rb OR extension:php` | hard-coded creds against the target | validate, stop |
| `{scope} "{domain}" "token" extension:sh OR extension:ps1` | deploy scripts with tokens | validate, stop |
| `{scope} filename:wp-config.php "DB_PASSWORD"` | WordPress config | reachability only, stop |
| `{scope} filename:config.php "db_password" OR "$dbpass"` | PHP app config | same |
| `{scope} filename:settings.py "SECRET_KEY" OR "DATABASES"` | Django settings | same |
| `{scope} filename:database.yml "password"` | Rails DB config | same |
| `{scope} filename:application.properties "password" OR "secret"` | Spring config | same |
| `{scope} filename:appsettings.json "ConnectionStrings" OR "Secret"` | .NET config | same |
| `{scope} filename:secrets.yml OR filename:secrets.json` | secrets files | same |
| `{scope} filename:.env "PASSWORD" OR "SECRET" OR "TOKEN"` | env files | same |
| `{scope} filename:.env.production OR filename:.env.prod` | production env | same |
| `{scope} filename:.htpasswd` | basic-auth hashes | note, stop |
| `{scope} filename:shadow OR filename:passwd root:` | OS credential files | note, stop |
| `{scope} filename:.bash_history OR filename:.zsh_history` | shell histories | read, stop |
| `{scope} filename:.mysql_history OR filename:.psql_history` | DB shell histories | read, stop |
| `{scope} filename:sftp-config.json OR filename:.ftpconfig` | editor SFTP creds | validate, stop |
| `{scope} filename:.dockercfg OR filename:.docker/config.json` | registry creds | validate, stop |
| `{scope} filename:.s3cfg OR filename:.boto` | S3 CLI creds | validate, stop |
| `{scope} filename:wp-config.php.bak OR filename:config.php.bak` | config backups | read, stop |
| `{scope} filename:vim_settings.xml` | IntelliJ pasted secrets ($2,400 pattern) | read, stop |
| `{scope} filename:.idea/dataSources.xml OR filename:.idea/workspace.xml` | JetBrains data sources | read, stop |
| `{scope} filename:Podfile "github.com" OR "https://" "@"` | mobile deps with creds ($1,500 pattern) | validate, stop |
| `{scope} filename:build.gradle OR filename:gradle.properties "password" OR "token"` | Android build secrets | validate, stop |
| `{scope} filename:local.properties "sdk" "password"` | Android local props | read, stop |
| `{scope} filename:Info.plist "ApiKey" OR "SecretKey"` | iOS plist keys | validate, stop |
| `{scope} filename:strings.xml "api_key" OR "secret"` | Android resources | validate, stop |
| `{scope} filename:postman_collection.json OR filename:postman_environment.json` | Postman exports with tokens | read, validate |
| `{scope} filename:insomnia.json OR filename:*.http "Authorization"` | REST client files | read, validate |
| `{scope} filename:.env.example "KEY=" -"your"` | example env that holds real values | read, validate |
| `{scope} "internal" "{domain}" extension:md OR extension:txt` | internal docs in repos | read hostnames |
| `{scope} "10." "192.168." "172.16." "password"` | internal IP and creds in code | record hosts, stop |
| `{scope} "TODO" "remove" "password" OR "hack" "token"` | developer notes next to secrets | read, validate |

### Sourcegraph and commit-history patterns

| Query | Finds | Next |
|---|---|---|
| `"{domain}" type:commit message:"remove" (password OR secret OR key OR token)` | commits that removed secrets | open diff, validate old value |
| `"{domain}" type:commit message:"oops" OR message:"accident" OR message:"wip"` | sloppy commits (often with secrets) | open diff |
| `repo:^github\.com/{brand}/ type:diff select:commit.diff.removed AKIA` | AWS keys removed from history | validate, stop |
| `repo:^github\.com/{brand}/ type:diff select:commit.diff.removed "BEGIN RSA PRIVATE KEY"` | removed private keys | validate, stop |
| `"{domain}" file:\.(env\|ini\|cfg\|conf)$ patterntype:regexp` | config files mentioning the domain | read, validate |
| `"{domain}" lang:yaml (password OR secret OR token) patterntype:keyword` | YAML configs | read, validate |
| `"{domain}" file:docker-compose` | compose files with env | read, validate |
| `"{domain}" file:\.(sh\|bash\|zsh)$ (curl OR wget) Authorization` | scripts calling the API with tokens | validate, stop |
| `"{domain}" file:(Jenkinsfile\|\.gitlab-ci\.yml\|\.travis\.yml)` | CI files naming internal hosts | read, record hosts |
| `"{domain}" file:\.ipynb (token OR password OR key)` | notebooks with outputs holding secrets | read, validate |
| `"{domain}" file:\.(log\|out)$` | committed logs | read, validate |
| `"{domain}" file:(Dockerfile\|\.dockerignore) ENV` | baked env | read, validate |
| `"{domain}" lang:Markdown (internal OR confidential OR "do not share")` | internal docs in repos | read |
| `"{domain}" file:(README\|runbook\|oncall)` | runbooks with hostnames and access steps | record |
| `context:global "X-{brand}-" (key OR token OR secret)` | the target's custom headers with values | validate, stop |
| `context:global "{brand}" "client_secret"` | OAuth secrets by brand | validate, stop |
| `context:global "{brand}.internal" OR "{brand}.corp" OR "{brand}-internal"` | internal TLD/host references | record hosts |
| `context:global "@{domain}" (password OR passwd) patterntype:regexp` | employee email with password nearby | validate, stop |
| `context:global "{domain}" file:\.pem$` | key files that mention the domain | identify, stop |

### Advanced: low-noise secret patterns

Always add `{scope}`. Prefer a key format plus a context word on the same file;
the bare format returns test keys. Lines marked "regex" need regex mode
(GitHub `/…/`, Sourcegraph `patterntype:regexp`).

| Query | Finds | Next |
|---|---|---|
| `{scope} path:.env "DB_PASSWORD=" -"DB_PASSWORD=secret" -"DB_PASSWORD=password" -"DB_PASSWORD=root"` | env files with non-placeholder DB password | validate reachability, stop |
| `{scope} filename:.env "AWS_SECRET_ACCESS_KEY=" "AWS_ACCESS_KEY_ID=AKIA"` | env AWS pairs | sts get-caller-identity, stop |
| `{scope} filename:.env.production OR filename:.env.prod "SECRET" OR "TOKEN" OR "PASSWORD"` | production env | validate, stop |
| `{scope} filename:application.yml "datasource" "password:" -"password: ${"` | Spring config with literal password | validate, stop |
| `{scope} filename:application.properties "spring.datasource.password=" -"=${"` | same, properties form | validate, stop |
| `{scope} filename:config.json "mongodb://" OR "postgres://" OR "mysql://" "@"` | DB URLs with creds | validate, stop |
| `{scope} filename:database.yml "production:" "password:" -"<%="` | Rails prod DB creds | validate, stop |
| `{scope} filename:wp-config.php "DB_PASSWORD" -"database_password_here"` | WordPress config | validate, stop |
| `{scope} filename:settings.py "SECRET_KEY" "DATABASES" -"os.environ"` | Django hard-coded secrets | record, stop |
| `{scope} filename:appsettings.json "ConnectionStrings" "Password=" -"{"` | .NET connection strings | validate, stop |
| `{scope} filename:secrets.yaml OR filename:secret.yaml "kind: Secret" "data:"` | K8s Secret manifests | base64-decode one value to classify, stop |
| `{scope} path:k8s OR path:helm OR path:charts "env:" "value:" ("PASSWORD" OR "TOKEN" OR "SECRET")` | manifests with plaintext env | validate, stop |
| `{scope} filename:values.yaml "password:" OR "secretKey:" OR "apiKey:" -"changeme"` | Helm values with creds | validate, stop |
| `{scope} filename:docker-compose.yml "MYSQL_ROOT_PASSWORD" OR "POSTGRES_PASSWORD" OR "REDIS_PASSWORD"` | compose DB passwords | validate, stop |
| `{scope} filename:Dockerfile "ARG" ("TOKEN" OR "SECRET" OR "PASSWORD") "ENV"` | build-arg and ENV secrets | validate, stop |
| `{scope} path:.github/workflows ("secrets." NOT "secrets.GITHUB_TOKEN") "curl" "Authorization"` | workflow tokens echoed in steps | record, stop |
| `{scope} path:.github/workflows "pull_request_target" "actions/checkout" "head.sha"` | pwn-request workflow pattern | report as CI issue, stop |
| `{scope} filename:.travis.yml "secure:" OR "api_key:" OR "password:"` | Travis config secrets | validate, stop |
| `{scope} filename:.circleci/config.yml "AWS_SECRET" OR "docker login -p" OR "password"` | CircleCI inline creds | validate, stop |
| `{scope} filename:.gitlab-ci.yml "docker login" "-p" OR "CI_JOB_TOKEN" "curl"` | GitLab CI creds | validate, stop |
| `{scope} filename:Jenkinsfile "withCredentials" OR "credentialsId" "password" -"credentials("` | Jenkins creds inline | validate, stop |
| `{scope} filename:bitbucket-pipelines.yml "$" "password" OR "token" "curl -u"` | Bitbucket pipeline creds | validate, stop |
| `{scope} filename:.npmrc "_authToken=" -"${NPM_TOKEN}"` | npm tokens | npm whoami, stop |
| `{scope} filename:.pypirc "password:" OR "pypi-AgEIcHlwaS5vcmc"` | PyPI tokens | validate scope, stop |
| `{scope} filename:.dockercfg OR filename:config.json "auths" "auth":` | Docker registry auth | decode username only, stop |
| `{scope} filename:settings.xml "<password>" "<server>" -"${"` | Maven repo creds | validate, stop |
| `{scope} filename:gradle.properties "password" OR "signing.key" OR "ossrh"` | Gradle signing and repo creds | validate, stop |
| `{scope} filename:terraform.tfvars OR filename:*.auto.tfvars "password" OR "secret" OR "token"` | Terraform variables | validate, stop |
| `{scope} filename:terraform.tfstate "access_key" OR "secret_key" OR "password"` | state with secrets | validate, stop |
| `{scope} filename:*.tf "access_key" "secret_key" -"var." -"data."` | hard-coded provider creds | validate, stop |
| `{scope} filename:ansible.cfg OR path:group_vars OR filename:vault.yml "password" -"$ANSIBLE_VAULT"` | Ansible plaintext secrets | validate, stop |
| `{scope} "$ANSIBLE_VAULT;1.1;AES256"` | Ansible vault blobs | note, offline crack only if in scope, stop |
| `{scope} filename:*.ovpn "auth-user-pass" OR "<key>"` | VPN profiles with keys | record, stop |
| `{scope} filename:id_rsa OR filename:id_ed25519 "BEGIN OPENSSH PRIVATE KEY"` | SSH keys | identify host via known_hosts nearby, stop |
| `{scope} filename:.htpasswd OR filename:htpasswd ":$apr1$" OR ":{SHA}"` | Apache password hashes | record, stop |
| `{scope} filename:shadow OR filename:passwd "root:" ":$6$" OR ":$y$"` | system hashes | record, stop |
| `{scope} filename:google-services.json "current_key" "mobilesdk_app_id"` | Android Firebase config | test key restrictions, stop |
| `{scope} filename:GoogleService-Info.plist "API_KEY" "GCM_SENDER_ID"` | iOS Firebase config | same |
| `{scope} filename:*.postman_environment.json OR filename:*.postman_collection.json "token" OR "password" OR "secret"` | Postman env and collection files | validate, stop |
| `{scope} "x-api-key" OR "X-Auth-Token" OR "Authorization: Bearer" filename:*.http OR filename:*.rest` | REST client files with tokens | validate, stop |
| `{scope} filename:*.har "Authorization" OR "Set-Cookie" OR "access_token"` | HAR with sessions | check expiry, stop |
| `{scope} filename:.bash_history OR filename:.zsh_history "export" OR "curl -u" OR "mysql -p"` | committed shell history | read, stop |
| `{scope} filename:*.sql "INSERT INTO" ("users" OR "accounts") "@{domain}"` | dumps with employee rows | row count only, stop |
| `{scope} filename:*.csv "@{domain}" ("password" OR "hash" OR "token")` | credentialed exports | header only, stop |
| `{scope} filename:serviceAccountKey.json OR filename:firebase-adminsdk "private_key"` | Firebase Admin SDK keys | validate read-only, stop |
| `{scope} filename:kubeconfig OR filename:.kube/config "client-key-data" OR "token:"` | kubeconfig creds | identify cluster, stop |
| `{scope} filename:credentials.json OR filename:token.json "refresh_token" "client_secret"` | Google OAuth user tokens | validate once, stop |
| `{scope} ("sk-ant-api03-" OR "sk-proj-" OR "gsk_" OR "hf_" OR "r8_") -"example"` | LLM provider keys | validate once, stop |
| `{scope} ("AKIA" OR "ASIA") /[A-Za-z0-9\/+=]{40}/ regex` | AWS ID with adjacent secret | sts, stop |
| `{scope} /SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}/ regex` | SendGrid keys | scope check, stop |
| `{scope} /xox[baprs]-[0-9A-Za-z-]{10,}/ regex` | Slack tokens | auth.test once, stop |
| `{scope} /sk_live_[0-9a-zA-Z]{24,}/ regex` | Stripe live secrets | validate read-only, stop |
| `{scope} /(ghp\|gho\|ghs\|ghu)_[A-Za-z0-9]{36}/ regex` | GitHub tokens | validate scope, stop |
| `{scope} /glpat-[0-9A-Za-z_-]{20}/ regex` | GitLab PATs | validate, stop |
| `{scope} /SK[0-9a-f]{32}/ "twilio" regex` | Twilio API key SIDs | pair with secret, stop |
| `{scope} /[0-9a-f]{32}-us[0-9]{1,2}/ regex` | Mailchimp keys | validate, stop |
| `{scope} /AIza[0-9A-Za-z_-]{35}/ regex` | Google API keys | restriction test, stop |
| `{scope} /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]+/ regex` | Slack webhooks | report, never post |
| `{scope} /https:\/\/[a-z0-9]+@o[0-9]+\.ingest\.sentry\.io\/[0-9]+/ regex` | Sentry DSNs | note, low severity unless abusable |
| `{scope} /\.(internal\|corp\|intra\|local)\.{domain}/ regex` | internal hostnames | record hosts, stop |
| `{scope} "intranet.{domain}" OR "vpn.{domain}" OR "jenkins.{domain}" OR "jira.{domain}"` | internal tooling hosts | record, probe in scope |
| `{scope} ".internal.{domain}" OR ".corp.{domain}" OR ".prod.{domain}" OR ".stg.{domain}"` | environment hosts | record, stop |

### Advanced: Sourcegraph regex and removed-secret hunting

Run with `sg()`; add `patterntype:regexp` where regex is used. `type:diff
select:commit.diff.removed` finds secrets that were committed then deleted.

| Query | Finds | Next |
|---|---|---|
| `context:global repo:^github\.com/{brand}/ type:diff select:commit.diff.removed (password\|secret\|token)\s*[:=]\s*['"][^'"]{12,}` | removed credential assignments | validate old value, stop |
| `context:global repo:^github\.com/{brand}/ type:diff select:commit.diff.removed ghp_ OR glpat- OR xox[bp]-` | removed Git/Slack tokens | validate, stop |
| `context:global repo:^github\.com/{brand}/ type:diff select:commit.diff.removed -----BEGIN` | removed private keys | validate, stop |
| `context:global repo:^github\.com/{brand}/ type:commit message:(secret OR token OR credential OR "api key" OR leak OR rotate)` | commits about secrets | open diff, stop |
| `context:global repo:^github\.com/{brand}/ type:commit message:(revert OR "remove .env" OR "delete .env" OR "oops")` | accidental commits | open diff, stop |
| `context:global file:\.env$ "{domain}" -file:example -file:sample -file:template patterntype:regexp` | real env files naming the domain | validate, stop |
| `context:global file:(^\|/)\.env\.(prod\|production\|staging)$ "{brand}"` | environment-specific env | validate, stop |
| `context:global "{domain}" file:\.(tfvars\|tfstate)$ patterntype:regexp` | Terraform with the domain | validate, stop |
| `context:global "{domain}" file:\.(kubeconfig\|kube/config)$ patterntype:regexp` | kubeconfigs | record cluster, stop |
| `context:global "{domain}" file:(secrets?\|credentials?)\.(ya?ml\|json)$ patterntype:regexp` | secrets files | validate, stop |
| `context:global "\.{domain}" lang:Go (NewClient OR http\.Get) Authorization patterntype:regexp` | hard-coded API calls with auth | validate, stop |
| `context:global "{domain}" lang:Python (requests\.(get\|post)) (headers\|auth) patterntype:regexp` | scripts calling the API with creds | validate, stop |
| `context:global "{domain}" lang:Shell (curl\|wget).*(-u\|--user\|-H ['"]Authorization) patterntype:regexp` | shell calls with creds | validate, stop |
| `context:global "{domain}" file:\.(pem\|key\|p12)$ -file:test patterntype:regexp` | key files tied to the domain | identify, stop |
| `context:global "{brand}" "jdbc:" (password OR pwd) -file:test patterntype:regexp` | JDBC URLs with creds | validate, stop |
| `context:global "smtp.{domain}" OR "mail.{domain}" (password OR smtp_pass) patterntype:regexp` | SMTP creds for the mail host | validate login only if in scope, stop |
| `context:global "{domain}" lang:Markdown ("ssh " OR "psql " OR "mysql -h ") patterntype:regexp` | runbooks with internal hosts and commands | record hosts, stop |
| `context:global "ldap://" OR "ldaps://" "{domain}" (bind OR password) patterntype:regexp` | LDAP bind creds | validate, stop |
| `context:global "{domain}" file:\.(ipynb\|rmd)$ (api_key OR secret OR token) patterntype:regexp` | notebooks with secrets | validate, stop |
| `context:global repo:^github\.com/[^/]+/[^/]*{brand} -repo:^github\.com/{brand}/ "{domain}" (password OR secret)` | forks and third-party repos mentioning the target | validate, stop |
