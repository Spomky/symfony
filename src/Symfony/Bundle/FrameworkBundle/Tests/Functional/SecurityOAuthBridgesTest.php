<?php

/*
 * This file is part of the Symfony package.
 *
 * (c) Fabien Potencier <fabien@symfony.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Symfony\Bundle\FrameworkBundle\Tests\Functional;

use Psr\Cache\CacheItemPoolInterface;
use Symfony\Component\KeyManagement\Bridge\AzureKeyVault\AzureKeyVaultFactory;
use Symfony\Component\KeyManagement\Bridge\GoogleCloudKms\GoogleCloudKmsFactory;
use Symfony\Component\Lock\LockFactory;
use Symfony\Component\Mailer\Bridge\Google\Transport\GmailTransportFactory;
use Symfony\Component\Mailer\Bridge\MicrosoftGraph\Transport\MicrosoftGraphTransportFactory;
use Symfony\Component\Notifier\Bridge\OrangeSms\OrangeSmsTransportFactory;

class SecurityOAuthBridgesTest extends AbstractWebTestCase
{
    public function testTheBridgesKeepTheirTokensInTheOAuthPoolUnderTheLockFactory()
    {
        foreach ([GmailTransportFactory::class, MicrosoftGraphTransportFactory::class, OrangeSmsTransportFactory::class, AzureKeyVaultFactory::class, GoogleCloudKmsFactory::class] as $class) {
            if (!class_exists($class)) {
                $this->markTestSkipped(\sprintf('"%s" is not installed.', $class));
            }
        }

        self::bootKernel(['test_case' => 'SecurityOAuthBridges']);
        $container = self::getContainer();

        $pool = $container->get('cache.oauth');
        $this->assertInstanceOf(CacheItemPoolInterface::class, $pool);

        foreach (['mailer.transport_factory.gmail', 'mailer.transport_factory.microsoftgraph', 'notifier.transport_factory.orange-sms', 'key_management.factory.azure_key_vault', 'key_management.factory.google_cloud_kms'] as $id) {
            $factory = $container->get('test.'.$id);

            $this->assertSame($pool, (new \ReflectionProperty($factory, 'pool'))->getValue($factory), $id);
            $this->assertInstanceOf(LockFactory::class, (new \ReflectionProperty($factory, 'lockFactory'))->getValue($factory), $id);
        }
    }
}
