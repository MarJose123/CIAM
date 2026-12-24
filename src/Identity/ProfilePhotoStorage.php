<?php

declare(strict_types=1);

namespace App\Identity;

use App\Entity\LocalAccount;
use Doctrine\ORM\EntityManagerInterface;
use Psr\Log\LoggerInterface;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\HttpFoundation\File\UploadedFile;

final readonly class ProfilePhotoStorage
{
    private const MAX_UPLOAD_BYTES = 5_242_880;
    private const MAX_PIXELS = 8_000_000;
    private const MAX_DIMENSION = 4096;

    public function __construct(
        private EntityManagerInterface $entityManager,
        private IdentityAuditLogger $audit,
        private LoggerInterface $logger,
        #[Autowire('%kernel.project_dir%/var/account-profile-photos')]
        private string $directory,
    ) {
    }

    public function isAvailable(): bool
    {
        return function_exists('imagecreatefromstring') && function_exists('imagewebp');
    }

    public function replace(LocalAccount $account, UploadedFile $upload): void
    {
        $newKey = $this->store($upload);
        $oldKey = $account->getProfilePhotoKey();

        try {
            $this->entityManager->wrapInTransaction(function () use ($account, $newKey): void {
                $account->setProfilePhotoKey($newKey);
                $this->audit->record('account.profile_photo_updated', $account);
            });
        } catch (\Throwable $exception) {
            $account->setProfilePhotoKey($oldKey);
            if (!$this->delete($newKey)) {
                $this->logger->warning('Unable to remove a failed profile photo upload.', [
                    'account_id' => $account->getId(),
                ]);
            }
            throw $exception;
        }

        $this->deletePreviousPhoto($account, $oldKey);
    }

    public function remove(LocalAccount $account): void
    {
        $oldKey = $account->getProfilePhotoKey();
        if ($oldKey === null) {
            return;
        }

        try {
            $this->entityManager->wrapInTransaction(function () use ($account): void {
                $account->setProfilePhotoKey(null);
                $this->audit->record('account.profile_photo_removed', $account);
            });
        } catch (\Throwable $exception) {
            $account->setProfilePhotoKey($oldKey);
            throw $exception;
        }
        $this->deletePreviousPhoto($account, $oldKey);
    }

    public function deleteAfterAccountDeletion(LocalAccount $account): void
    {
        $key = $account->getProfilePhotoKey();
        if (!$this->delete($key)) {
            $this->logger->warning('Unable to remove a deleted account profile photo.', [
                'account_id' => $account->getId(),
            ]);
        }
    }

    public function pathFor(?string $key): ?string
    {
        if ($key === null || preg_match('/\A[a-f0-9]{64}\z/D', $key) !== 1) {
            return null;
        }

        $path = $this->directory.'/'.$key.'.webp';

        return is_file($path) ? $path : null;
    }

    private function store(UploadedFile $upload): string
    {
        if (!$this->isAvailable()) {
            throw new \RuntimeException('WebP image processing is not available.');
        }

        $size = $upload->getSize();
        if (!$upload->isValid() || $size === null || $size < 1 || $size > self::MAX_UPLOAD_BYTES) {
            throw new \InvalidArgumentException('Choose a valid image smaller than 5 MB.');
        }

        $bytes = file_get_contents($upload->getPathname());
        if (!is_string($bytes) || strlen($bytes) > self::MAX_UPLOAD_BYTES) {
            throw new \InvalidArgumentException('Choose a valid image smaller than 5 MB.');
        }

        $fileInfo = new \finfo(FILEINFO_MIME_TYPE);
        set_error_handler(static function (int $severity, string $message, string $file, int $line): never {
            throw new \ErrorException($message, 0, $severity, $file, $line);
        });
        try {
            $mimeType = $fileInfo->buffer($bytes);
            $imageInfo = getimagesizefromstring($bytes);
        } catch (\ErrorException|\ValueError) {
            throw new \InvalidArgumentException('The image contents could not be inspected.');
        } finally {
            restore_error_handler();
        }
        $allowedTypes = [
            'image/jpeg' => IMAGETYPE_JPEG,
            'image/png' => IMAGETYPE_PNG,
            'image/webp' => IMAGETYPE_WEBP,
        ];
        if (
            !is_string($mimeType)
            || !isset($allowedTypes[$mimeType])
            || !is_array($imageInfo)
            || ($imageInfo['mime'] ?? null) !== $mimeType
            || ($imageInfo[2] ?? null) !== $allowedTypes[$mimeType]
        ) {
            throw new \InvalidArgumentException('Only JPEG, PNG, and WebP image files are supported.');
        }

        $width = $imageInfo[0] ?? 0;
        $height = $imageInfo[1] ?? 0;
        if (
            !is_int($width)
            || !is_int($height)
            || $width < 1
            || $height < 1
            || $width > self::MAX_DIMENSION
            || $height > self::MAX_DIMENSION
            || $width * $height > self::MAX_PIXELS
        ) {
            throw new \InvalidArgumentException('The image dimensions are too large.');
        }

        set_error_handler(static function (int $severity, string $message, string $file, int $line): never {
            throw new \ErrorException($message, 0, $severity, $file, $line);
        });
        try {
            $image = imagecreatefromstring($bytes);
        } catch (\ErrorException|\ValueError) {
            throw new \InvalidArgumentException('The image contents could not be decoded.');
        } finally {
            restore_error_handler();
        }

        if (!$image instanceof \GdImage) {
            throw new \InvalidArgumentException('The image contents could not be decoded.');
        }

        if (!is_dir($this->directory) && !mkdir($this->directory, 0700, true) && !is_dir($this->directory)) {
            imagedestroy($image);
            throw new \RuntimeException('Profile photo storage is unavailable.');
        }
        if (!chmod($this->directory, 0700)) {
            imagedestroy($image);
            throw new \RuntimeException('Profile photo storage is unavailable.');
        }

        $key = bin2hex(random_bytes(32));
        $path = $this->directory.'/'.$key.'.webp';
        try {
            if (!imagewebp($image, $path, 82) || !chmod($path, 0600)) {
                $this->delete($key);
                throw new \RuntimeException('The profile photo could not be stored.');
            }
        } finally {
            imagedestroy($image);
        }

        return $key;
    }

    private function deletePreviousPhoto(LocalAccount $account, ?string $key): void
    {
        if (!$this->delete($key)) {
            $this->logger->warning('Unable to remove an obsolete profile photo.', [
                'account_id' => $account->getId(),
            ]);
        }
    }

    private function delete(?string $key): bool
    {
        $path = $this->pathFor($key);
        if ($path === null) {
            return true;
        }

        return unlink($path);
    }
}
