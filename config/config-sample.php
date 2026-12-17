<?php

// Path to your WWPass service provider CRT and KEY files.
define('WWPASS_CERT_FILE', "/etc/ssl/yourcompany.com.crt");
define('WWPASS_KEY_FILE', "/etc/ssl/yourcompany.com.key");

// Path to the WWPass certificate authority file.
define('WWPASS_CA_FILE', "config/wwpass_sp_ca.crt");

// Session expiration timeout in seconds, prolonged automatically by user activity.
define('WWPASS_TICKET_TTL', 1200);

// Set to true to request PIN or biometrics each time user signs in, set to false otherwise.
define('WWPASS_PIN_REQUIRED', true);

// Log out on hardware PassKey removal, default true
define('WWPASS_LOGOUT_ON_KEY_REMOVAL', true);

// MAX allocated resources, storage size in bytes
define('MAX_RECORDS_PER_USER', 10000);
define('MAX_STORAGE_PER_USER', 1024 * 1024 * 1024);

// Some upper limits
define('MAX_SAFENAME_LENGTH', 20);
define('MAX_FILENAME_LENGTH', 40);
define('MAX_URL_LENGTH', 2048);
define('MAX_NOTES_SIZE', 2000);

// User inactivity reminder, set to 9 min. After another minute (total 10 minutes) a user will be logged out automatically
define('IDLE_TIMEOUT', 540);

// logs are written to the dedicated files in LOG_DIR or to SYSLOG service or both
// Path to PassHub log directory
define('LOG_DIR', '/var/log/passhub');

define('SYSLOG', true);

// ** Database **

// Database name
define('DB_NAME', 'passhub');
// Mongodb connection line (unsafe!)
define('MONGODB_CONNECTION_LINE', 'mongodb://localhost');

//Example connection line with username, password, and non-default port
//define('MONGODB_CONNECTION_LINE', "mongodb://username:password@localhost:port");

//Example connection line for distributed Mongodb.
//define('MONGODB_CONNECTION_LINE', "mongodb://username:password@phub-srv1:port,phub-srv2:port,phub-arbiter:port/phub?replicaSet=rsphub&ssl=true");


// ** FILE storage** all sizes in Bytes 
define('MAX_FILE_SIZE', 5 * 1024 * 1024);

// local file storage: FILE_DIR should be created in advance
define('FILE_DIR', '/var/lib/passhub');

// or, S3-compatible file storage:
/*
define(
  'S3_CONFIG', [
      'version' => 'latest',
      'region'  => 'sfo2',
      'endpoint' => 'https://sfo2.digitaloceanspaces.com',
      'credentials' => [
          'key'    => 'some_key',
          'secret' => 'some_secret',
      ],
  ] 
); 
define('S3_BUCKET', 'phub');
*/

// or,Google drive
//define('GOOGLE_CREDS', 'google_drive_credentials.json');

// ** Mail **

// Email address to handle end-user support requests.
define('SUPPORT_MAIL_ADDRESS', 'support@yourcompany.com');

// local SMTP on Unix server, sendmail_from defaults to noreply@<host domain name>
// to override the setting:
define('SENDMAIL_FROM', "noreply@yourcompany.com");

//  or, mail client of the external server, requires  "sudo apt install php-mail"
/*
define(
    'SMTP_SERVER', [
      'host' => 'ssl://smtp.gmail.com',
      'port' => '465',
      'auth' => true,
      'username' => 'mycompanylazymail@gmail.com',
      'password' => 'ppppp'
    ]
);
*/

// ** Access control and sharing method
// IF LDAP is defined, it has the higher priority


/*
define(
    'LDAP', [
      // Active directory server schema, name and port
      'url' => 'ldaps://ad.xxxx.lan:636',

      'base_dn' => "ou=office,dc=xxxx, dc=lan",

      // When creating new user account, Passhub identifies a user by UserPrincipal name, which consists of user name (logon name), separator (the @ symbol), and domain name (UPN suffix). In case the user provides only username, without @-symbol and domain, the `domain` parameter is added to obtain UPN

      'domain' => "xxxx.lan",

      // Group, which allows to access PassHub:
      'group' => "CN=Passhub Users,OU=Groups,OU=Office,DC=xxxx,DC=lan",

      // cerdentials used by Passhub itself when cheking user membership to the above group
      'bind_dn' => "cn=xxxxx,ou=xxxxx,dc=wwpass,dc=lan",
      'bind_pwd' => "xxxxx"
    ]
);
*/

// Azure & EntraID Definition, has the highest priority

/*
define(
    'AZURE', [

    // App Registration ID's
    'application_client_id' => "XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX",
    'directory_tenant_id' => "XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX",

    // App Registration Client Secret
    'client_value' => "XXXXX~XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX",

    // Name of Groups in Entra ID
    'user_group' => "PasshubUsers",
    'admin_group' => "PasshubAdmins",
    ]
);
*/

// Google Workspace / Cloud Identity IAM

/*
define(
    'GOOGLE_IAM', [

    // OAuth 2.0 Client ID (Web application type, from Google Cloud Console)
    'client_id' => "XXXXXXXXXXXX-XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX.apps.googleusercontent.com",

    // OAuth 2.0 Client Secret
    'client_secret' => "GOCSPX-XXXXXXXXXXXXXXXXXXXXXXXXXX",

    // Path to service account JSON key file (with domain-wide delegation enabled)
    'service_account_file' => "/etc/passhub/google-service-account.json",

    // Google Workspace admin email (used for domain-wide delegation impersonation)
    'admin_email' => "admin@yourcompany.com",

    // Google Group emails for user and admin access
    'user_group' => "passhub-users@yourcompany.com",
    'admin_group' => "passhub-admins@yourcompany.com",
    ]
);
*/

// if LDAP is not defined: allowed mail domains, space separated
define('MAIL_DOMAIN', "yourcompany.com domain2.com ");

// or use your mail only to start
// define('MAIL_DOMAIN', "you@yourcompany.com");
// 
// define('MAIL_DOMAIN', "any");

// E-mail verification code: lifetime in seconds and number of attempts to enter it
define('EMAIL_CODE_TTL', 10*60);
define('EMAIL_CODE_MAX_ATTEMPTS', 3);

// Sharing invitation expiration timeout, default 48 hours (anonymous accounts only)
define('SHARING_CODE_TTL', 48*60*60);

// white-label login page 
// define('LOGIN_PAGE', "views/login.html");

// ** CrowdStrike SIEM Integration (Falcon Next-Gen SIEM / LogScale HEC) **
// Enable CrowdStrike SIEM connector for IAM audit events
// define('CROWDSTRIKE_SIEM_ENABLED', true);

// Falcon LogScale HTTP Event Collector ingest URL for your CrowdStrike cloud
// region, shown alongside the token when you create it (Next-Gen SIEM > Data
// sources > HTTP Event Collector), e.g.
// 'https://<your-cid>.ingest.us-1.crowdstrike.com/api/v1/ingest/hec/event'
// define('CROWDSTRIKE_INGEST_URL', 'https://your-logscale-host/api/v1/ingest/hec/event');

// HEC ingest token
// define('CROWDSTRIKE_HEC_TOKEN', 'your_hec_ingest_token_here');

// Optional HEC metadata (all default sensibly if omitted)
// define('CROWDSTRIKE_HEC_SOURCE', 'passhub');
// define('CROWDSTRIKE_HEC_SOURCETYPE', 'passhub:audit');
// define('CROWDSTRIKE_HEC_HOST', 'passhub.company.com');

// ** Microsoft Sentinel Integration (Azure Monitor Logs Ingestion API) **
// Enable Microsoft Sentinel connector for IAM audit events
// define('MS_SENTINEL_ENABLED', true);

// Azure AD (Entra ID) app registration used for the client-credentials flow.
// The app registration needs the "Monitoring Metrics Publisher" role on the
// Data Collection Rule (or the Log Analytics workspace) below.
// define('MS_SENTINEL_TENANT_ID', 'XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX');
// define('MS_SENTINEL_CLIENT_ID', 'XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX');
// define('MS_SENTINEL_CLIENT_SECRET', 'your_client_secret_here');

// Data Collection Endpoint (DCE) ingestion URL, e.g.
// 'https://my-dce-name-xxxx.eastus-1.ingest.monitor.azure.com'
// define('MS_SENTINEL_DCE_ENDPOINT', 'https://your-dce.ingest.monitor.azure.com');

// Immutable ID of the Data Collection Rule (DCR), e.g. 'dcr-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx'
// define('MS_SENTINEL_DCR_IMMUTABLE_ID', 'dcr-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx');

// Stream name declared in the DCR that maps to your custom table
// (custom tables/streams must end in "_CL")
// define('MS_SENTINEL_STREAM_NAME', 'Custom-PassHubAuditLogs_CL');
