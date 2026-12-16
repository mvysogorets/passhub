<?php

/**
 * Puid.php
 *
 * PHP version 7
 *
 * modified code of https://github.com/altmetric/mongo-session-handler
 *
 * @license http://opensource.org/licenses/mit-license.php The MIT License
 */


namespace PassHub;

class Puid 
{
    private $mng;
    private $PUID;

    function __construct($mng, $PUID) {
        $this->mng = $mng;
        $this->PUID = $PUID;
    }

    // lifetime of a mailed verification code, seconds
    public static function codeTTL() {
        return defined('EMAIL_CODE_TTL') ? EMAIL_CODE_TTL : 10 * 60;
    }

    // how many times a mailed verification code may be entered
    public static function codeMaxAttempts() {
        return defined('EMAIL_CODE_MAX_ATTEMPTS') ? EMAIL_CODE_MAX_ATTEMPTS : 3;
    }

    private static function isCodeExpired($record) {
        return time() - strtotime($record->created) > self::codeTTL();
    }

    public function isValidated() {
        $cursor = $this->mng->reg_codes->find(['PUID' => $this->PUID, 'verified' => true]);
        $puids = $cursor->toArray();
        $num_puids = count($puids);
        if ($num_puids == 0) {
            return false;
        }
        if ($num_puids == 1) {  //found, delete all others
            return true;
        }
        Utils::err("internal error usr 339 count " . $num_puids);
        return false; //multiple code records;
    }

    public function getUserByPuid($last_seen_update = true) {

        $cursor = $this->mng->users->find([ 'PUID' => $this->PUID ]);
        $puids = $cursor->toArray();
        $num_puids = count($puids);
        if ($num_puids == 1) {
            $UserID = (string)($puids[0]->_id);
            Utils::err("PUID " . $puid . " found in users " . $UserID);
            return ["UserID" => $UserID, "status" => "Ok"];
        }
        if ($num_puids == 0) {  // try legacy table
            $cursor = $this->mng->puids->find(['PUID' => $this->PUID]);
            $puids = $cursor->toArray();
            $num_puids = count($puids);
            if ($num_puids == 0) {
                return ["status" => "not found"];
            }
            if ($num_puids == 1) {
                /*
                if($last_seen_update) {
                    $user = new User($this->mng, $puids[0]->UserID);
                    $user->updateLastSeen();
                }
                    */
                return ["UserID" => $puids[0]->UserID, "status" => "Ok"];
            }
        }
        Utils::err("internal error usr 34 count " . $num_puids . " puid " . $puid);
        return array("status" =>"internal error usr 34"); //multiple PUID records;
    }
    
    public function getVerificationCode($mng, $email, $purpose = "registration") {

        $email = strtolower($email);

        try {
            $existing_user = User::getUserByMail($mng, $email);

            if ($existing_user !== null) {

                if($purpose == "change") {
                    if($_SESSION['UserID'] == (string)$existing_user->_id) {
                        return ["status" => "same email address " . $email];
                    }
                }
                return ["status" => "The email address is already in use. Please provide another email address."];
            } 
        }
        catch (\Exception $e) {
            Utils::err("getUserByMail exception: ", $e->getMessage());
            return ["status" => "The email address is already in use. Please provide another email address."];
        }

        $v1 = random_int(0, 9999);
        $v2 = random_int(0, 9999);
        $v3 = random_int(0, 9999);
        $v4 = random_int(0, 9999);
        $result = false;
        $v = sprintf("%04d-%04d-%04d-%04d", $v1, $v2, $v3, $v4);
        $code6 = sprintf("%06d", random_int(0, 999999));
        $code_array = [
            'PUID' => $this->PUID, 
            'code' => $v, 
            'code6' => $code6, 
            'verified' => false,
            'attempts' => 0,
            'created' => Date('c'),
            'email' => $email];

        $collection = ($purpose == "change") ? $this->mng->change_mail_codes : $this->mng->reg_codes;

        // only the latest code stays valid, otherwise each new one would add its own attempts
        $collection->deleteMany(['PUID' => $this->PUID, 'verified' => false]);

        $result = $collection->insertOne($code_array);
        if ($result->getInsertedCount() != 1 ) {
            Utils::err("Error puid 106");
            return ["status" => "Internal Error 106"];
        }
        return ["status" => "Ok", "code" => $v, 'code6' => $code6];
    }
    
    public function createUser($req /* $publicKey, $encryptedPrivateKey*/) {

        $record = [
            'publicKey_CSE' =>$req->publicKey,
            'privateKey_CSE' => $req->encryptedPrivateKey,
            'currentSafe' => null
        ];
  
        if (defined('LDAP') || defined('AZURE') || defined('GOOGLE_IAM')) {
            $email = $_SESSION['email'];
            $userprincipalname = $_SESSION['userprincipalname'];
        } else if (defined('MAIL_DOMAIN')) {
            $cursor = $this->mng->reg_codes->find(['PUID' => $this->PUID, 'verified' => true]);
            $puids = $cursor->toArray();
            $num_puids = count($puids);
            if ($num_puids == 1) {  //found, delete all others
                if (property_exists($puids[0], 'email')) {
                    $email = $puids[0]->email;

                    $mail_domains = preg_split("/[\s,]+/", strtolower(MAIL_DOMAIN));

                    for($i = 0; $i < count($mail_domains); $i++) { 
                        if ($mail_domains[$i] === strtolower($email)) {
                            $record['site_admin'] = true;
                        }
                    }    
                }
            }
        }
  
        if (isset($email)) {
            $record['email'] = $email;

            // invited as admin
            $invitation = $this->mng->mail_invitations->findOne(['email' => strtolower($email), 'admin' => true]);
            if ($invitation) {
                $record['site_admin'] = true;
            }
        }
        if (isset($userprincipalname)) {
            $record['userprincipalname'] = $userprincipalname;
        }
  
        if (defined('PREMIUM')  && defined('PUBLIC_SERVICE')) {
            $record['plan'] = FREE[0]['NAME'];
        }
  
        if (isset($_SESSION['company'])) {
            $record['company'] = $_SESSION['company'];
        }

        try {
            $r = $this->mng->users->insertOne($record);
        } catch (Exception $e) {
        }
  
        $UserID = (string)$r->getInsertedId();
        if (1) {
            $this->mng->puids->insertOne(['PUID' => $this->PUID, 'UserID' => $UserID]);
        }
        if (isset($req->import)) { 
            $user = new User($this->mng, $UserID);

            // (????) set the current date to the imported template items, according to customer requiests

            $now = Date('c');
            // works for both safes and folders: each may have items and nested folders
            $touch = function ($node) use (&$touch, $now) {
                foreach ($node->items ?? [] as $i => $item) {
                    // each item is a JSON string
                    $js = json_decode($item);
                    if ($js !== null) {
                        $js->lastModified = $now;
                        $node->items[$i] = json_encode($js);
                    }
                }
                foreach ($node->folders ?? [] as $folder) {
                    $touch($folder);
                }
            };
            foreach ($req->import as $safe) {
                $touch($safe);
            }

            $user->importSafes($req);
        }
        if (isset($email)) {
            Utils::err("new user $email $UserID " . $_SERVER['REMOTE_ADDR'] . " " .  $_SERVER['HTTP_USER_AGENT']);

            if(defined('ADMIN_NOTIFICATION_MAIL')) {
                Utils::sendMail(
                    to: ADMIN_NOTIFICATION_MAIL, 
                    subject: "A new passhub account created", 
                    body_txt: "A user with the email address " . $email . " has created a new account in " . $_SERVER['HTTP_HOST']);
            }
        }
        Utils::log("new user $UserID " . $_SERVER['REMOTE_ADDR'] . " " .  $_SERVER['HTTP_USER_AGENT']);

        if(!defined('PUBLIC_SERVICE')) {
            if(defined('REGISTRATION_ACCESS_CODE') && isset($_SESSION['REGISTRATION_ACCESS_CODE']) &&  ($_SESSION['REGISTRATION_ACCESS_CODE'] == REGISTRATION_ACCESS_CODE)) {
                Utils::audit_log($this->mng, ["actor" => $email, "operation" => "Create account", "access_code" => "..." . substr(REGISTRATION_ACCESS_CODE,-4)]);
            } else {
               Utils::audit_log($this->mng, ["actor" => $email, "operation" => "Create account"]);
            }
        }
   
        return array("UserID" => (string)$UserID, "status" => "Ok");
    }

    public function processCode6($code6, $purpose = "registration") {
        if ($purpose == "change") {
            $collection = $this->mng->change_mail_codes;
        } else {
            $collection = $this->mng->reg_codes;
        }

        // anything but a string would reach MongoDB as a query operator
        if (!is_string($code6)) {
            Utils::err("process_code6: malformed code, PUID " . $this->PUID);
            return "Unknown or expired verification code";
        }

        $record = $collection->findOne(
            ['PUID' => $this->PUID, 'verified' => false],
            ['sort' => ['_id' => -1]]
        );

        if ($record === null) {
            $used = $collection->findOne(['PUID' => $this->PUID, 'code6' => $code6, 'verified' => true]);
            return $used ? "Verification code already used" : "Unknown or expired verification code";
        }

        if (self::isCodeExpired($record)) {
            Utils::err("Verification code expired, PUID " . $this->PUID);
            return "The verification code has expired. Please request a new one";
        }

        $max_attempts = self::codeMaxAttempts();
        $too_many = "Too many attempts. Please request a new verification code";

        // count the attempt before comparing, in one operation, so parallel requests cannot exceed the limit
        $record = $collection->findOneAndUpdate(
            ['_id' => $record->_id, 'verified' => false, 'attempts' => ['$not' => ['$gte' => $max_attempts]]],
            ['$inc' => ['attempts' => 1]],
            ['returnDocument' => \MongoDB\Operation\FindOneAndUpdate::RETURN_DOCUMENT_AFTER]
        );

        if ($record === null) {
            return $too_many;
        }

        if (!hash_equals((string)$record->code6, $code6)) {
            Utils::err("Wrong verification code, attempt " . $record->attempts . " PUID " . $this->PUID);
            $left = $max_attempts - $record->attempts;
            return $left > 0 ? "Unknown or expired verification code. Attempts left: " . $left : $too_many;
        }

        $collection->updateOne(['_id' => $record->_id], ['$set' => ['verified' => true]]);

        // PUID verified, delete all other codes
        $collection->deleteMany(['PUID' => $this->PUID, 'verified' =>false]);

        $result = $this->getUserByPuid();

        if ($result['status'] != "not found") {
            $UserID = $result['UserID'];
            $user = new User($this->mng, $UserID);
            $user->setEmailAddress($record->email);
            if ($purpose == "registration") {
                Utils::err("user " . $UserID  . " registered mail " . $record->email);
            } else {
                Utils::err("user " . $UserID  . " changed mail to " . $record->email);
            }
        }
        return ['status' => "Ok", 'email' => $record->email];
    }

    static function processRegCode1($mng, $code, $purpose = "registration") {

        Utils::err("process_reg_code1 " . $purpose . " " . $code);
        if ($purpose == "change") {
            $collection = $mng->change_mail_codes;
        } else {
            $collection = $mng->reg_codes;
        }
        if (!is_string($code)) {
            return "Unknown or expired verification code";
        }
        $cursor = $collection->find(['code' => $code]);
    
        $codes = $cursor->toArray();
        $num_codes = count($codes);
        if ($num_codes == 0) {
            return "Unknown or expired verification code: " . $code;
        }
        if ($num_codes == 1) {
            if (true) {
    //        if ($PUID === $codes[0]->PUID) {
                if ($codes[0]->verified == false) {
                    if (self::isCodeExpired($codes[0])) {
                        return "The verification code has expired. Please request a new one";
                    }
                    $collection->updateOne(['code' => $code], ['$set' => ['verified' => true]]);
                    $PUID = $codes[0]->PUID;
    
                    // PUID verified, delete all other codes
                    $collection->deleteMany(['PUID' => $PUID, 'verified' =>false]);

                    $puid = new Puid($mng, $PUID);
    
                    $result = $puid->getUserByPuid();
                    if ($result['status'] != "not found") {
                        $UserID = $result['UserID'];
                        $user = new User($mng, $UserID);
                        $user->setEmailAddress($codes[0]->email);
                        Utils::err("user " . $UserID  . " registered mail " . $codes[0]->email);
                    }
                    return "Ok";
                }
                return "Verification code already used";
            }
            return "You must log in with the same WWPass Key that you used when submitting your email address.";
        }
        Utils::err("Internal error usr 312 count " . $num_puids);
        return "Internal error usr 312"; //multiple code records;
    }
    
}
