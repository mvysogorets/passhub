<?php

/**
 * Invite a user by email: command line counterpart of Iam::addWhiteMailList().
 * Adds the address to the mail_invitations collection, sends the invitation
 * mail and writes an audit record.
 *
 * Settings come from <root>/config/<host>.config.php, libraries and mail
 * templates from the same web site directory <root>.
 */

// this file may sit under the web server document root
if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}

function fail(string $message, int $code = 1): void
{
    fwrite(STDERR, $message . PHP_EOL);
    exit($code);
}

$usage = <<<EOF
Usage: php invite.php [options] email host root

  email              address to invite
  host               site host name, <subdomain>.<domain>; settings are read
                     from <root>/config/<host>.config.php
  root               web site directory with vendor/ and config/

  --admin            invite as site administrator
  --company=ID       company id, 24 hex digits
  --actor=NAME       "actor" in the audit log, default: configurator

  Example: 
  php invite.php --admin x.y@example.com yoursite.passhub.com /var/www/passhub.com
EOF;

$options = getopt('h', ['help', 'admin', 'company:', 'actor:'], $first);
$args = array_slice($argv, $first);

if (isset($options['h']) || isset($options['help']) || count($args) !== 3) {
    fail($usage, 2);
}

// lower case: Iam::isMailAuthorized() looks invitations up by strtolower(email)
$email = strtolower($args[0]);
// deliberately strict: the address goes into mail headers and HTML
if (!preg_match('/^[a-z0-9._%+-]+@[a-z0-9-]+(\.[a-z0-9-]+)+$/D', $email)) {
    fail("Error: invalid email address: {$args[0]}");
}

$company = $options['company'] ?? null;
if ($company !== null && !(strlen($company) == 24 && ctype_xdigit($company))) {
    fail('Error: company id must be 24 hex digits');
}
$asAdmin = isset($options['admin']);
$actor = $options['actor'] ?? 'configurator';

// --- site config and libraries ----------------------------------------------

$host = strtolower($args[1]);
// strict: the host name becomes a part of a file path
if (!preg_match('/^[a-z0-9-]+(\.[a-z0-9-]+)+$/D', $host)) {
    fail("Error: invalid host name: {$args[1]}");
}
$siteRoot = realpath($args[2]);
if ($siteRoot === false || !is_file("$siteRoot/vendor/autoload.php")) {
    fail("Error: vendor/autoload.php not found in {$args[2]}");
}
$templateDir = "$siteRoot/config";
$configFile = "$templateDir/$host.config.php";
if (!is_readable($configFile)) {
    fail("Error: cannot read site config $configFile");
}

// read by code which normally runs under the web server
$_SERVER['SERVER_NAME'] = $host;

// config.php may use paths relative to the site root
chdir($siteRoot);
require $configFile;
require "$siteRoot/vendor/autoload.php";

foreach (['MONGODB_CONNECTION_LINE', 'DB_NAME'] as $name) {
    if (!defined($name)) {
        fail("Error: $name is not defined in $configFile");
    }
}

// --- mail templates, checked before touching the database -------------------

$templates = [];
foreach (['subject' => 'invitation_mail_subject.txt', 'text' => 'invitation_mail.txt', 'html' => 'invitation_mail.html'] as $key => $file) {
    $content = @file_get_contents("$templateDir/$file");
    if (!$content) {
        fail("Error: $templateDir/$file absent or empty");
    }
    $templates[$key] = str_replace(
        ['<!--email placeholder-->', '<!--url placeholder-->'],
        [$email, $host],
        $content
    );
}

// --- mail --------------------------------------------------------------------

function sendInvitation(string $email, array $mail, string $host): void
{
    $subject = trim($mail['subject']);
    $smtp = defined('SMTP_SERVER') ? SMTP_SERVER : null;

    if ($smtp && stristr($smtp['host'] ?? '', 'in-v3.mailjet.com')) {
        $client = new \Mailjet\Client($smtp['username'], $smtp['password'], true, ['version' => 'v3.1']);
        $response = $client->post(\Mailjet\Resources::$Email, ['body' => ['Messages' => [[
            'From' => ['Email' => $smtp['from']],
            'To' => [['Email' => $email]],
            'Subject' => $subject,
            'TextPart' => $mail['text'],
            'HTMLPart' => $mail['html'],
        ]]]]);
        if (!$response->success()) {
            throw new \RuntimeException('Mailjet: ' . json_encode($response->getData()));
        }
        return;
    }

    $boundary = 'passhub-' . bin2hex(random_bytes(12));
    $body = '';
    foreach (['text/plain' => $mail['text'], 'text/html' => $mail['html']] as $type => $content) {
        $body .= "--$boundary\r\n"
            . "Content-Type: $type; charset=UTF-8\r\n"
            . "Content-Transfer-Encoding: base64\r\n\r\n"
            . chunk_split(base64_encode($content));
    }
    $body .= "--$boundary--\r\n";

    $headers = [
        'MIME-Version' => '1.0',
        'Content-Type' => "multipart/alternative; boundary=\"$boundary\"",
    ];
    $encodedSubject = '=?UTF-8?B?' . base64_encode($subject) . '?=';

    if ($smtp) {
        $from = $smtp['from'] ?? $smtp['username'];
        if (!class_exists('Mail')) {
            // PEAR Mail installed system wide, "apt install php-mail"
            @include_once 'Mail.php';
        }
        if (!class_exists('Mail')) {
            throw new \RuntimeException('PEAR Mail is not installed');
        }
        $headers += [
            'From' => "<$from>",
            'To' => "<$email>",
            'Subject' => $encodedSubject,
            'Date' => date('r'),
            'Message-ID' => "<$boundary@$host>",
        ];
        $result = \Mail::factory('smtp', $smtp)->send("<$email>", $headers, $body);
        if (is_a($result, 'PEAR_Error')) {
            throw new \RuntimeException($result->getMessage());
        }
        return;
    }

    // local mail server
    $from = (defined('SENDMAIL_FROM') && SENDMAIL_FROM) ? SENDMAIL_FROM : "noreply@$host";
    $headers['From'] = $from;
    if (!mail($email, $encodedSubject, $body, $headers, '-f' . escapeshellarg($from))) {
        throw new \RuntimeException('mail() failed');
    }
}

// --- invite ------------------------------------------------------------------

try {
    $mng = (new \MongoDB\Client(MONGODB_CONNECTION_LINE))->selectDatabase(DB_NAME);

    // both checks ignore case
    $sameEmail = ['email' => new \MongoDB\BSON\Regex('^' . preg_quote($email) . '$', 'i')];
    if ($mng->mail_invitations->findOne($sameEmail) || \PassHub\User::findUserByMail($mng, $email)) {
        fail("already used: $email", 3);
    }

    $invitation = ['email' => $email];
    if ($company !== null) {
        $invitation['company'] = $company;
    }
    if ($asAdmin) {
        $invitation['admin'] = true;
    }
    $mng->mail_invitations->insertOne($invitation);

    try {
        sendInvitation($email, $templates, $host);
    } catch (\Throwable $e) {
        // remove the invitation, so that the command can simply be run again
        $mng->mail_invitations->deleteMany(['email' => $email]);
        fail("Error: invitation not sent to $email: " . $e->getMessage());
    }
} catch (\Throwable $e) {
    fail('Error: ' . $e->getMessage());
}

try {
    // also forwards the record to CrowdStrike / Sentinel if configured
    \PassHub\Utils::audit_log($mng, [
        'actor' => $actor,
        'operation' => $asAdmin ? 'inviteAdmin' : 'invite',
        'user' => $email,
    ]);
} catch (\Throwable $e) {
    fwrite(STDERR, 'Warning: invitation sent, but audit failed: ' . $e->getMessage() . PHP_EOL);
}

echo "Invited $email" . PHP_EOL;
