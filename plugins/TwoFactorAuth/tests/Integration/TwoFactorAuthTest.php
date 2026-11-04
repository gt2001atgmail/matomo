<?php

/**
 * Matomo - free/libre analytics platform
 *
 * @link    https://matomo.org
 * @license https://www.gnu.org/licenses/gpl-3.0.html GPL v3 or later
 */

namespace Piwik\Plugins\TwoFactorAuth\tests\Integration;

use Piwik\Access;
use Piwik\API\Request;
use Piwik\Auth;
use Piwik\AuthResult;
use Piwik\Exception\NoPrivilegesException;
use Piwik\Http\BadRequestException;
use Piwik\Exception\NoWebsiteFoundException;
use Piwik\IP;
use Piwik\Nonce;
use Piwik\Piwik;
use Piwik\Session\SessionFingerprint;
use Piwik\Session\SessionNamespace;
use Piwik\Container\StaticContainer;
use Piwik\Plugins\Login\Auth as LoginAuth;
use Piwik\Plugins\Login\PasswordVerifier;
use Piwik\Plugins\Login\Security\BruteForceDetection;
use Piwik\Plugins\Login\SystemSettings as LoginSystemSettings;
use Piwik\Plugins\TwoFactorAuth\Dao\RecoveryCodeDao;
use Piwik\Plugins\TwoFactorAuth\Dao\TwoFaSecretRandomGenerator;
use Piwik\Plugins\TwoFactorAuth\SystemSettings;
use Piwik\Plugins\TwoFactorAuth\TwoFactorAuthentication;
use Piwik\Plugins\TwoFactorAuth\Controller;
use Piwik\Plugins\TwoFactorAuth\TwoFactorAuth;
use Piwik\Plugins\TwoFactorAuth\Validator;
use Piwik\Plugins\UsersManager\API;
use Piwik\Plugins\UsersManager\Model;
use Piwik\Plugins\UsersManager\UserUpdater;
use Piwik\Request\AuthenticationToken;
use Piwik\Tests\Framework\TestCase\IntegrationTestCase;

/**
 * @group TwoFactorAuth
 * @group Plugins
 */
class TwoFactorAuthTest extends IntegrationTestCase
{
    /**
     * @var RecoveryCodeDao
     */
    private $dao;

    /**
     * @var SystemSettings
     */
    private $settings;

    /**
     * @var TwoFactorAuthentication
     */
    private $twoFa;

    /**
     * @var BruteForceDetection
     */
    private $bruteForceDetection;

    private $userWith2Fa = 'myloginWith';
    private $userWithout2Fa = 'myloginWithout';
    private $userPassword = '123abcDk3_l3';
    private $user2faSecret = '123456';

    private $otherUserWith2Fa = 'myotherloginwith';
    private $otherUser2faSecret = '654321';

    public function setUp(): void
    {
        parent::setUp();

        foreach ([$this->userWith2Fa, $this->userWithout2Fa, $this->otherUserWith2Fa] as $user) {
            API::getInstance()->addUser($user, $this->userPassword, $user . '@matomo.org');
            $userUpdater = new UserUpdater();
            $userUpdater->setSuperUserAccessWithoutCurrentPassword($user, 1);
        }

        $this->dao = StaticContainer::get(RecoveryCodeDao::class);
        $this->settings = new SystemSettings();
        $secretGenerator = new TwoFaSecretRandomGenerator();
        $this->twoFa = new TwoFactorAuthentication($this->settings, $this->dao, $secretGenerator);

        $this->dao->createRecoveryCodesForLogin($this->userWith2Fa);
        $this->dao->createRecoveryCodesForLogin($this->otherUserWith2Fa);
        $this->twoFa->saveSecret($this->userWith2Fa, $this->user2faSecret);
        $this->twoFa->saveSecret($this->otherUserWith2Fa, $this->otherUser2faSecret);

        $this->bruteForceDetection = StaticContainer::get(BruteForceDetection::class);
        $this->bruteForceDetection->deleteAll();

        unset($_GET['authCode']);

        // default to an unauthenticated request; tests that need a specific user set it explicitly
        $this->setCurrentUser('anonymous');
    }

    public function tearDown(): void
    {
        $this->bruteForceDetection->deleteAll();
        unset(
            $_GET['authCode'],
            $_GET['authCodeNonce'],
            $_GET['module'],
            $_GET['action'],
            $_GET['token_auth'],
            $_GET['force_api_session'],
            $_GET['disableNonce']
        );
        unset($_POST['authCode'], $_POST['disableNonce']);
        // the session is not reset between tests, so leftover fingerprints or setup secrets would leak
        $_SESSION = [];
    }

    public function testDisableTwoFactorAuthRendersAuthCodeFormWhenPasswordVerifiedButNoAuthCodeProvided()
    {
        $nonce = $this->setUpVerifiedDisableFlow($this->userWith2Fa);
        $_POST['disableNonce'] = $nonce;

        $result = StaticContainer::get(Controller::class)->disableTwoFactorAuth();

        // the auth code form is shown and 2fa stays enabled until a valid code is provided
        $this->assertStringContainsString('disable_2fa_authcode', $result);
        $this->assertTrue(TwoFactorAuthentication::isUserUsingTwoFactorAuthentication($this->userWith2Fa));
    }

    public function testDisableTwoFactorAuthRejectsInvalidAuthCodeAndKeeps2FaEnabled()
    {
        $this->assertCount(0, $this->bruteForceDetection->getAll());

        $nonce = $this->setUpVerifiedDisableFlow($this->userWith2Fa);
        $_POST['disableNonce'] = $nonce;
        $_POST['authCode'] = '000000';

        $result = StaticContainer::get(Controller::class)->disableTwoFactorAuth();

        $this->assertStringContainsString('disable_2fa_authcode', $result);
        $this->assertStringContainsString('TwoFactorAuth_InvalidAuthCode', $result);
        $this->assertTrue(TwoFactorAuthentication::isUserUsingTwoFactorAuthentication($this->userWith2Fa));

        // an invalid code is treated as a failed authentication attempt
        $attempts = $this->bruteForceDetection->getAll();
        $this->assertCount(1, $attempts);
        $this->assertSame($this->userWith2Fa, $attempts[0]['login']);
    }

    public function testDisableTwoFactorAuthDisables2FaWhenValidAuthCodeProvided()
    {
        $nonce = $this->setUpVerifiedDisableFlow($this->userWith2Fa);
        $_POST['disableNonce'] = $nonce;
        $_POST['authCode'] = $this->generateValidAuthCode($this->user2faSecret);

        $this->disableTwoFactorAuthExpectingRedirect();

        $this->assertFalse(TwoFactorAuthentication::isUserUsingTwoFactorAuthentication($this->userWith2Fa));
    }

    public function testDisableTwoFactorAuthAcceptsValidAuthCodeAfterAnInvalidOneWithTheSameNonce()
    {
        $nonce = $this->setUpVerifiedDisableFlow($this->userWith2Fa);
        $_POST['disableNonce'] = $nonce;
        $_POST['authCode'] = '000000';

        StaticContainer::get(Controller::class)->disableTwoFactorAuth();
        $this->assertTrue(TwoFactorAuthentication::isUserUsingTwoFactorAuthentication($this->userWith2Fa));

        $_POST['authCode'] = $this->generateValidAuthCode($this->user2faSecret);

        $this->disableTwoFactorAuthExpectingRedirect();

        $this->assertFalse(TwoFactorAuthentication::isUserUsingTwoFactorAuthentication($this->userWith2Fa));
    }

    public function testDisableTwoFactorAuthIsRefusedWhenIpIsBlockedByBruteForceDetection()
    {
        $this->setUpVerifiedDisableFlow($this->userWith2Fa);

        $ip = IP::getIpFromHeader();
        $attempts = (new LoginSystemSettings())->maxFailedLoginsPerMinutes->getValue() + 1;
        for ($i = 0; $i < $attempts; $i++) {
            $this->bruteForceDetection->addFailedAttempt($ip);
        }
        $this->assertFalse($this->bruteForceDetection->isAllowedToLogin($ip));

        $this->expectException(NoPrivilegesException::class);
        $this->expectExceptionMessage('Login_LoginNotAllowedBecauseBlocked');

        // dispatching the controller action posts this event before running it
        Piwik::postEvent('Controller.TwoFactorAuth.disableTwoFactorAuth');
    }

    public function testDisableTwoFactorAuthDisables2FaWhenValidRecoveryCodeProvided()
    {
        $recoveryCode = $this->dao->getAllRecoveryCodesForLogin($this->userWith2Fa)[0];

        $nonce = $this->setUpVerifiedDisableFlow($this->userWith2Fa);
        $_POST['disableNonce'] = $nonce;
        $_POST['authCode'] = $recoveryCode;

        $this->disableTwoFactorAuthExpectingRedirect();

        $this->assertFalse(TwoFactorAuthentication::isUserUsingTwoFactorAuthentication($this->userWith2Fa));
    }

    public function testDisableTwoFactorAuthThrowsWhenNonceIsInvalidEvenWhenPasswordVerified()
    {
        $this->setUpVerifiedDisableFlow($this->userWith2Fa);
        $_POST['disableNonce'] = 'not-a-valid-nonce';
        $_POST['authCode'] = $this->generateValidAuthCode($this->user2faSecret);

        try {
            StaticContainer::get(Controller::class)->disableTwoFactorAuth();
            $this->fail('Expected a security check exception to be thrown for the invalid nonce');
        } catch (\Exception $e) {
            $this->assertStringContainsString('General_ExceptionSecurityCheckFailed', $e->getMessage());
        }

        // 2fa must remain enabled when the nonce is invalid
        $this->assertTrue(TwoFactorAuthentication::isUserUsingTwoFactorAuthentication($this->userWith2Fa));
    }

    private function disableTwoFactorAuthExpectingRedirect(): void
    {
        // the test users are super users, so the notification email can look up the current user
        Access::getInstance()->setSuperUserAccess(true);

        try {
            StaticContainer::get(Controller::class)->disableTwoFactorAuth();
            $this->fail('Expected the action to end with a redirect');
        } catch (NoWebsiteFoundException $e) {
            // outside a web request, redirectToIndex() swallows the redirect and ends with this exception
        }
    }

    public function testDisableTwoFactorAuthRejectsInvalidNonceBeforeAskingForThePassword()
    {
        $this->setCurrentUser($this->userWith2Fa);
        $fingerprint = new SessionFingerprint();
        $fingerprint->initialize($this->userWith2Fa, $this->userWith2Fa . '-token');
        $fingerprint->setTwoFactorAuthenticationVerified($this->userWith2Fa);

        $_GET['disableNonce'] = 'not-a-valid-nonce';

        $this->expectException(BadRequestException::class);
        $this->expectExceptionMessage('General_ExceptionSecurityCheckFailed');

        StaticContainer::get(Controller::class)->disableTwoFactorAuth();
    }

    /**
     * Puts the session into the state right before the auth code confirmation: 2FA verified on login and the
     * password verified recently. Returns a valid disable nonce.
     */
    private function setUpVerifiedDisableFlow(string $login): string
    {
        $this->setCurrentUser($login);

        $fingerprint = new SessionFingerprint();
        $fingerprint->initialize($login, $login . '-token');
        $fingerprint->setTwoFactorAuthenticationVerified($login);

        $verifier = new PasswordVerifier();
        $verifier->setDisableRedirect();
        $verifier->requirePasswordVerifiedRecently(['module' => 'TwoFactorAuth', 'action' => 'disableTwoFactorAuth']);
        $verifier->setPasswordVerifiedCorrectly($login);

        return Nonce::getNonce(Controller::DISABLE_2FA_NONCE);
    }

    public function testLoginTwoFactorAuthRequiresFreshLoginWhenCurrentUserDoesNotMatchPendingSessionUser()
    {
        $this->setCurrentUser($this->otherUserWith2Fa);

        $sessionFingerprint = new SessionFingerprint();
        $sessionFingerprint->initialize($this->userWith2Fa, 'pending-session-token');

        $result = StaticContainer::get(Controller::class)->loginTwoFactorAuth();

        $this->assertStringContainsString('form_login', $result);
        $this->assertNull($sessionFingerprint->getUser());
        $this->assertTrue(Access::getInstance()->wasSessionExpired());
    }

    public function testLoginTwoFactorAuthRendersForPendingSessionUser()
    {
        $this->setCurrentUser($this->userWith2Fa);

        $sessionFingerprint = new SessionFingerprint();
        $sessionFingerprint->initialize($this->userWith2Fa, 'pending-session-token');

        $result = StaticContainer::get(Controller::class)->loginTwoFactorAuth();
        $this->assertStringContainsString('form_authcode', $result);
    }

    public function testOnLoginSetupTwoFactorAuthRendersWhenEnforcedAndUserNotEnrolled()
    {
        $this->setTwoFaRequired(true);
        $this->setCurrentUser($this->userWithout2Fa);

        $sessionFingerprint = new SessionFingerprint();
        $sessionFingerprint->initialize($this->userWithout2Fa, 'pending-session-token');

        $result = StaticContainer::get(Controller::class)->onLoginSetupTwoFactorAuth();

        // standalone="true" is only rendered by the login-only template
        $this->assertStringContainsString('standalone="true"', $result);
        $this->assertStringContainsString('auth-code-nonce', $result);
    }

    public function testOnLoginSetupTwoFactorAuthRendersWhenTwoFactorAuthWasResetDuringAVerifiedSession()
    {
        $this->setTwoFaRequired(true);
        $this->setCurrentUser($this->userWithout2Fa);

        // a superuser may reset a user's 2fa while that user has an already verified session, which leaves
        // them unenrolled but still verified - they have to be able to enroll again
        $sessionFingerprint = new SessionFingerprint();
        $sessionFingerprint->initialize($this->userWithout2Fa, 'pending-session-token');
        $sessionFingerprint->setTwoFactorAuthenticationVerified($this->userWithout2Fa);

        $result = StaticContainer::get(Controller::class)->onLoginSetupTwoFactorAuth();

        $this->assertStringContainsString('standalone="true"', $result);
    }

    public function testOnLoginSetupTwoFactorAuthEnrollsUserWhenEnforcedAndCodeIsValid()
    {
        $this->setTwoFaRequired(true);
        $this->setCurrentUser($this->userWithout2Fa);

        $sessionFingerprint = new SessionFingerprint();
        $sessionFingerprint->initialize($this->userWithout2Fa, 'pending-session-token');

        $this->dao->createRecoveryCodesForLogin($this->userWithout2Fa);

        $newSecret = $this->twoFa->generateSecret();
        $session = new SessionNamespace('TwoFactorAuthenticator');
        $session->secret = $newSecret;
        $_GET['authCode'] = $this->generateValidAuthCode($newSecret);
        $_GET['authCodeNonce'] = Nonce::getNonce(Controller::AUTH_CODE_NONCE);

        try {
            StaticContainer::get(Controller::class)->onLoginSetupTwoFactorAuth();
        } catch (\Exception $e) {
            // the setup redirects once finished, which cannot complete outside of a web request
        }

        $user = (new Model())->getUser($this->userWithout2Fa);
        $this->assertSame($newSecret, $user['twofactor_secret']);
        $this->assertTrue($sessionFingerprint->hasVerifiedTwoFactor());
    }

    public function testOnLoginSetupTwoFactorAuthRedirectsToTheDashboardWhenUserAlreadyUsesTwoFactorAuth()
    {
        $this->setTwoFaRequired(true);
        $this->setCurrentUser($this->userWith2Fa);

        // as after completing the setup, which verifies the session
        $sessionFingerprint = new SessionFingerprint();
        $sessionFingerprint->initialize($this->userWith2Fa, 'pending-session-token');
        $sessionFingerprint->setTwoFactorAuthenticationVerified($this->userWith2Fa);

        $this->expectException(\Exception::class);
        $this->expectExceptionMessage('Matomo would redirect you to this URL: index.php');

        StaticContainer::get(Controller::class)->onLoginSetupTwoFactorAuth();
    }

    public function testOnLoginSetupTwoFactorAuthNotAvailableWhenTwoFactorAuthIsNotEnforced()
    {
        $this->setCurrentUser($this->userWithout2Fa);

        $sessionFingerprint = new SessionFingerprint();
        $sessionFingerprint->initialize($this->userWithout2Fa, 'pending-session-token');

        $this->expectException(\Exception::class);
        $this->expectExceptionMessage('not available');

        StaticContainer::get(Controller::class)->onLoginSetupTwoFactorAuth();
    }

    public function testOnLoginSetupTwoFactorAuthNotAvailableWhenSessionUserDoesNotMatchCurrentUser()
    {
        $this->setTwoFaRequired(true);
        $this->setCurrentUser($this->userWithout2Fa);

        $sessionFingerprint = new SessionFingerprint();
        $sessionFingerprint->initialize($this->otherUserWith2Fa, 'pending-session-token');

        $this->expectException(\Exception::class);
        $this->expectExceptionMessage('not available');

        StaticContainer::get(Controller::class)->onLoginSetupTwoFactorAuth();
    }

    public function testOnLoginSetupTwoFactorAuthKeepsExistingSecretWhenUserAlreadyUsesTwoFactorAuth()
    {
        $this->setTwoFaRequired(true);
        $this->setCurrentUser($this->userWith2Fa);

        $sessionFingerprint = new SessionFingerprint();
        $sessionFingerprint->initialize($this->userWith2Fa, 'pending-session-token');

        // simulate a submitted setup form holding a valid code for a freshly generated secret
        $replacementSecret = $this->twoFa->generateSecret();
        $session = new SessionNamespace('TwoFactorAuthenticator');
        $session->secret = $replacementSecret;
        $_GET['authCode'] = $this->generateValidAuthCode($replacementSecret);
        $_GET['authCodeNonce'] = Nonce::getNonce(Controller::AUTH_CODE_NONCE);

        $exception = null;

        try {
            StaticContainer::get(Controller::class)->onLoginSetupTwoFactorAuth();
        } catch (\Exception $e) {
            $exception = $e;
        }

        $user = (new Model())->getUser($this->userWith2Fa);
        $this->assertSame($this->user2faSecret, $user['twofactor_secret']);
        $this->assertNotNull($exception, 'The setup should have redirected');
        $this->assertStringContainsString('Matomo would redirect you to this URL: index.php', $exception->getMessage());
    }

    public function testOnRequestDispatchRequiresFreshLoginWhenDifferentUserIsAuthenticatedDuringPendingSession()
    {
        $this->setCurrentUser($this->otherUserWith2Fa);
        $sessionFingerprint = new SessionFingerprint();
        $sessionFingerprint->initialize($this->userWith2Fa, 'pending-session-token');

        $module = 'UsersManager';
        $action = 'index';
        $parameters = [];

        $plugin = new TwoFactorAuth();
        $plugin->onRequestDispatch($module, $action, $parameters);

        $this->assertSame(\Piwik\Piwik::getLoginPluginName(), $module);
        $this->assertSame('login', $action);
        $this->assertNull($sessionFingerprint->getUser());
        $this->assertTrue(Access::getInstance()->wasSessionExpired());
    }

    public function testOnRequestDispatchRequiresTwoFactorAuthWhenTokenDidNotAuthenticateTheRequest()
    {
        // the session authenticated the request and kept its own token, so the supplied token is not
        // the one the current access was granted with
        $this->setCurrentUser($this->otherUserWith2Fa, 'pending-session-token');
        $sessionFingerprint = new SessionFingerprint();
        $sessionFingerprint->initialize($this->userWith2Fa, 'pending-session-token');

        $this->setTokenAuthRequest('a-different-token', true);

        $module = 'Widgetize';
        $action = 'iframe';
        $parameters = [];

        $plugin = new TwoFactorAuth();
        $plugin->onRequestDispatch($module, $action, $parameters);

        $this->assertSame(\Piwik\Piwik::getLoginPluginName(), $module);
        $this->assertSame('login', $action);
    }

    public function testOnRequestDispatchSkipsTwoFactorAuthWhenAuthenticatedByTokenOnly()
    {
        // the supplied token is the one the current access was granted with, which is needed eg for
        // rendering exported widgets authenticated by token
        $this->setCurrentUser($this->otherUserWith2Fa, 'a-token-that-authenticated');
        $sessionFingerprint = new SessionFingerprint();
        $sessionFingerprint->initialize($this->userWith2Fa, 'pending-session-token');

        $this->setTokenAuthRequest('a-token-that-authenticated', false);

        $module = 'Widgetize';
        $action = 'iframe';
        $parameters = [];

        $plugin = new TwoFactorAuth();
        $plugin->onRequestDispatch($module, $action, $parameters);

        $this->assertSame('Widgetize', $module);
        $this->assertSame('iframe', $action);
    }

    public function testOnRequestDispatchSkipsTwoFactorAuthWhenTokenAuthenticatedRequestDespiteForcedSessionAuth()
    {
        // `force_api_session=1` only asks for session authentication - when that does not happen the
        // token still authenticates the request, and such a request stays exempt from 2fa
        $this->setCurrentUser($this->otherUserWith2Fa, 'a-token-that-authenticated');
        $sessionFingerprint = new SessionFingerprint();
        $sessionFingerprint->initialize($this->userWith2Fa, 'pending-session-token');

        $this->setTokenAuthRequest('a-token-that-authenticated', true);

        $module = 'Widgetize';
        $action = 'iframe';
        $parameters = [];

        $plugin = new TwoFactorAuth();
        $plugin->onRequestDispatch($module, $action, $parameters);

        $this->assertSame('Widgetize', $module);
        $this->assertSame('iframe', $action);
    }

    public function testValidatorDetectsPendingSessionUserMismatch()
    {
        $this->setCurrentUser($this->otherUserWith2Fa);
        $sessionFingerprint = new SessionFingerprint();
        $sessionFingerprint->initialize($this->userWith2Fa, 'pending-session-token');

        $validator = StaticContainer::get(Validator::class);

        $this->assertTrue($validator->hasPendingSessionTwoFactorAuthentication());
        $this->assertFalse($validator->isCurrentUserMatchingSessionUser());
    }

    public function testValidatorIgnoresUnverifiedSessionForUserWithoutTwoFactorAuthentication()
    {
        $this->setCurrentUser($this->otherUserWith2Fa);
        $sessionFingerprint = new SessionFingerprint();
        $sessionFingerprint->initialize($this->userWithout2Fa, 'plain-session-token');

        $validator = StaticContainer::get(Validator::class);

        $this->assertFalse($validator->hasPendingSessionTwoFactorAuthentication());
        $this->assertFalse($validator->isCurrentUserMatchingSessionUser());
    }

    public function testOnCreateAppSpecificTokenAuthCanAuthenticateWhenUserNotUsesTwoFA()
    {
        $token = Request::processRequest('UsersManager.createAppSpecificTokenAuth', array(
            'userLogin' => $this->userWithout2Fa,
            'passwordConfirmation' => $this->userPassword,
            'description' => 'twofa test',
        ));
        $this->assertEquals(32, strlen($token));
    }

    public function testOnCreateAppSpecificTokenAuthFailsWhenNotAuthenticatedEvenWhen2FAenabled()
    {
        $this->expectException(\Exception::class);
        $this->expectExceptionMessage('UsersManager_CurrentPasswordNotCorrect');

        Request::processRequest('UsersManager.createAppSpecificTokenAuth', array(
            'userLogin' => $this->userWith2Fa,
            'passwordConfirmation' => 'invalidPAssword',
            'description' => 'twofa test',
        ));
    }

    public function testOnCreateAppSpecificTokenAuthThrowsErrorWhenMissingTokenWhenUsing2FaAndAuthenticatedCorrectly()
    {
        $this->expectException(\Exception::class);
        $this->expectExceptionMessage('TwoFactorAuth_MissingAuthCodeAPI');

        Request::processRequest('UsersManager.createAppSpecificTokenAuth', array(

            'userLogin' => $this->userWith2Fa,
            'passwordConfirmation' => $this->userPassword,
            'description' => 'twofa test',
        ));
    }

    public function testOnCreateAppSpecificTokenAuthThrowsErrorWhenInvalidTokenWhenUsing2FaAndAuthenticatedCorrectly()
    {
        $this->expectException(\Exception::class);
        $this->expectExceptionMessage('TwoFactorAuth_InvalidAuthCode');

        $_GET['authCode'] = '111222';
        Request::processRequest('UsersManager.createAppSpecificTokenAuth', array(
            'userLogin' => $this->userWith2Fa,
            'passwordConfirmation' => $this->userPassword,
            'description' => 'twofa test',
        ));
    }

    public function testOnCreateAppSpecificTokenAuthThrowsErrorWhenMissingTokenWhenUsing2FaAndAuthenticatedCorrectlyUsingEmail()
    {
        $this->expectException(\Exception::class);
        $this->expectExceptionMessage('TwoFactorAuth_MissingAuthCodeAPI');

        Request::processRequest('UsersManager.createAppSpecificTokenAuth', array(
            'userLogin' => $this->userWith2Fa . '@matomo.org',
            'passwordConfirmation' => $this->userPassword,
            'description' => 'twofa test',
        ));
    }

    public function testOnCreateAppSpecificTokenAuthThrowsErrorWhenInvalidTokenWhenUsing2FaAndAuthenticatedCorrectlyUsingEmail()
    {
        $this->expectException(\Exception::class);
        $this->expectExceptionMessage('TwoFactorAuth_InvalidAuthCode');

        $_GET['authCode'] = '111222';
        Request::processRequest('UsersManager.createAppSpecificTokenAuth', array(
            'userLogin' => $this->userWith2Fa . '@matomo.org',
            'passwordConfirmation' => $this->userPassword,
            'description' => 'twofa test',
        ));
    }

    public function testOnCreateAppSpecificTokenAuthRecordsFailedAttemptWhenInvalidAuthCode()
    {
        $this->assertCount(0, $this->bruteForceDetection->getAll());

        $_GET['authCode'] = '111222';
        try {
            Request::processRequest('UsersManager.createAppSpecificTokenAuth', array(
                'userLogin' => $this->userWith2Fa,
                'passwordConfirmation' => $this->userPassword,
                'description' => 'twofa test',
            ));
            $this->fail('Expected an exception to be thrown for the invalid auth code');
        } catch (\Exception $e) {
            $this->assertStringContainsString('TwoFactorAuth_InvalidAuthCode', $e->getMessage());
        }

        $attempts = $this->bruteForceDetection->getAll();
        $this->assertCount(1, $attempts);
        $this->assertSame($this->userWith2Fa, $attempts[0]['login']);
    }

    public function testOnCreateAppSpecificTokenAuthRecordsFailedAttemptWhenMissingAuthCode()
    {
        $this->assertCount(0, $this->bruteForceDetection->getAll());

        try {
            Request::processRequest('UsersManager.createAppSpecificTokenAuth', array(
                'userLogin' => $this->userWith2Fa,
                'passwordConfirmation' => $this->userPassword,
                'description' => 'twofa test',
            ));
            $this->fail('Expected an exception to be thrown for the missing auth code');
        } catch (\Exception $e) {
            $this->assertStringContainsString('TwoFactorAuth_MissingAuthCodeAPI', $e->getMessage());
        }

        $attempts = $this->bruteForceDetection->getAll();
        $this->assertCount(1, $attempts);
        $this->assertSame($this->userWith2Fa, $attempts[0]['login']);
    }

    public function testOnCreateAppSpecificTokenAuthDoesNotRecordFailedAttemptWhenAuthCodeIsValid()
    {
        $_GET['authCode'] = $this->generateValidAuthCode($this->user2faSecret);
        $token = Request::processRequest('UsersManager.createAppSpecificTokenAuth', array(
            'userLogin' => $this->userWith2Fa,
            'passwordConfirmation' => $this->userPassword,
            'description' => 'twofa test',
        ));

        $this->assertEquals(32, strlen($token));
        $this->assertCount(0, $this->bruteForceDetection->getAll());
    }

    public function testOnCreateAppSpecificTokenAuthReturnsCorrectTokenWhenProvidingCorrectAuthTokenOnAuthenticationUsingEmail()
    {
        $_GET['authCode'] = $this->generateValidAuthCode($this->user2faSecret);
        $token = Request::processRequest('UsersManager.createAppSpecificTokenAuth', array(
            'userLogin' => $this->userWith2Fa . '@matomo.org',
            'passwordConfirmation' => $this->userPassword,
            'description' => 'twofa test',
        ));
        $this->assertEquals(32, strlen($token));
    }

    public function testOnCreateAppSpecificTokenAuthReturnsCorrectTokenWhenProvidingCorrectAuthTokenOnAuthentication()
    {
        $_GET['authCode'] = $this->generateValidAuthCode($this->user2faSecret);
        $token = Request::processRequest('UsersManager.createAppSpecificTokenAuth', array(
            'userLogin' => $this->userWith2Fa,
            'passwordConfirmation' => $this->userPassword,
            'description' => 'twofa test',
        ));
        $this->assertEquals(32, strlen($token));
    }

    public function testOnSuccessfulSessionRecordsFailedAttemptWhenInvalidAuthCodeDuringLogme()
    {
        $_GET['module'] = 'Login';
        $_GET['action'] = 'logme';
        $_GET['authCode'] = '111222';

        $this->assertCount(0, $this->bruteForceDetection->getAll());

        $plugin = new TwoFactorAuth();
        $plugin->onSuccessfulSession($this->userWith2Fa);

        $attempts = $this->bruteForceDetection->getAll();
        $this->assertCount(1, $attempts);
        $this->assertSame($this->userWith2Fa, $attempts[0]['login']);
    }

    public function testOnSuccessfulSessionDoesNotRecordFailedAttemptWhenNoAuthCodeDuringLogme()
    {
        $_GET['module'] = 'Login';
        $_GET['action'] = 'logme';

        $plugin = new TwoFactorAuth();
        $plugin->onSuccessfulSession($this->userWith2Fa);

        $this->assertCount(0, $this->bruteForceDetection->getAll());
    }

    public function testOnDeleteUserRemovesAllRecoveryCodesWhenUsingTwoFa()
    {
        Access::getInstance()->setSuperUserAccess(true);
        $this->assertNotEmpty($this->dao->getAllRecoveryCodesForLogin($this->userWith2Fa));
        Request::processRequest('UsersManager.deleteUser', array(
            'userLogin' => $this->userWith2Fa,
        ));
        $this->assertEmpty($this->dao->getAllRecoveryCodesForLogin($this->userWith2Fa));
    }

    public function testOnDeleteUserDoesNotFailToDeleteUserNotUsingTwoFa()
    {
        Access::getInstance()->setSuperUserAccess(true);
        $this->expectNotToPerformAssertions();
        Request::processRequest('UsersManager.deleteUser', array(
            'userLogin' => $this->userWithout2Fa,
        ));
    }

    private function setTwoFaRequired(bool $isRequired): void
    {
        // must go through the container: resolving it applies the test config decoration, which would
        // otherwise reset the value afterwards
        Access::doAsSuperUser(function () use ($isRequired) {
            StaticContainer::get(SystemSettings::class)->twoFactorAuthRequired->setValue($isRequired ? 1 : 0);
        });
    }

    private function generateValidAuthCode($secret)
    {
        $code = new \TwoFactorAuthenticator();
        return $code->getCode($secret);
    }

    /**
     * Puts the request and the auth object into the state they have after a token was supplied and
     * `Piwik\Plugins\Login\Login::apiRequestAuthenticate()` reloaded the auth for it.
     */
    private function setTokenAuthRequest(string $tokenAuth, bool $forceApiSession): void
    {
        $_GET['token_auth'] = $tokenAuth;

        if ($forceApiSession) {
            $_GET['force_api_session'] = '1';
        }

        StaticContainer::getContainer()->set(AuthenticationToken::class, new AuthenticationToken());

        $auth = new LoginAuth();
        $auth->setLogin(null);
        $auth->setTokenAuth($tokenAuth);
        StaticContainer::getContainer()->set('Piwik\Auth', $auth);
    }

    private function setCurrentUser(string $login, ?string $tokenAuth = null): void
    {
        $auth = $this->getMockBuilder(Auth::class)
                    ->onlyMethods(['getName', 'setTokenAuth', 'getTokenAuthSecret', 'getLogin', 'setLogin', 'setPassword', 'setPasswordHash', 'authenticate'])
                    ->getMock();
        $auth->method('authenticate')
            ->willReturn(new AuthResult(AuthResult::SUCCESS, $login, $tokenAuth ?? $login . '-token'));

        Access::getInstance()->setSuperUserAccess(false);
        Access::getInstance()->reloadAccess($auth);
    }
}
