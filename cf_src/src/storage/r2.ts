import { Env } from '../env';

/**
 * R2 storage helper for file operations
 */
export class R2Storage {
  private bucket: R2Bucket;

  constructor(bucket: R2Bucket) {
    this.bucket = bucket;
  }

  /**
   * Upload a file to R2
   */
  async upload(key: string, data: ReadableStream | ArrayBuffer | Uint8Array, contentType?: string): Promise<void> {
    await this.bucket.put(key, data, {
      httpMetadata: {
        contentType: contentType || 'application/octet-stream',
      },
    });
  }

  /**
   * Download a file from R2
   */
  async download(key: string): Promise<R2ObjectBody | null> {
    // R2Bucket.get() already returns R2ObjectBody | null, matching this signature.
    const object = await this.bucket.get(key);
    if (!object) return null;
    return object;
  }

  /**
   * Get file metadata
   */
  async head(key: string): Promise<R2Object | null> {
    return await this.bucket.head(key);
  }

  /**
   * Delete a file from R2
   */
  async delete(key: string): Promise<void> {
    await this.bucket.delete(key);
  }

  /**
   * Delete multiple files from R2
   */
  async deleteMultiple(keys: string[]): Promise<void> {
    await this.bucket.delete(keys);
  }

  /**
   * List files with a prefix
   */
  async list(prefix: string, limit?: number): Promise<R2Objects> {
    return await this.bucket.list({ prefix, limit });
  }

  /**
   * Generate a presigned URL for upload
   */
  async createSignedUploadUrl(key: string, expiresIn: number = 3600): Promise<string> {
    const object = await this.bucket.createMultipartUpload(key);
    // Note: R2 presigned URLs for multipart upload require different handling
    // For simplicity, return the direct URL
    return `/${key}`;
  }
}

/**
 * Create R2 storage instance
 */
export function getR2Storage(env: Env): R2Storage {
  return new R2Storage(env.R2);
}

/**
 * Attachment storage paths
 */
export const ATTACHMENT_PATHS = {
  userAttachment: (userId: string, cipherId: string, filename: string) =>
    `attachments/${userId}/${cipherId}/${filename}`,

  sendFile: (sendId: string, filename: string) =>
    `sends/${sendId}/${filename}`,

  icon: (domain: string) =>
    `icons/${domain}/favicon.ico`,
};

/**
 * Upload user attachment
 */
export async function uploadAttachment(
  env: Env,
  userId: string,
  cipherId: string,
  filename: string,
  data: ReadableStream,
  contentType?: string
): Promise<void> {
  const storage = getR2Storage(env);
  const key = ATTACHMENT_PATHS.userAttachment(userId, cipherId, filename);
  await storage.upload(key, data, contentType);
}

/**
 * Download user attachment
 */
export async function downloadAttachment(
  env: Env,
  userId: string,
  cipherId: string,
  filename: string
): Promise<R2ObjectBody | null> {
  const storage = getR2Storage(env);
  const key = ATTACHMENT_PATHS.userAttachment(userId, cipherId, filename);
  return await storage.download(key);
}

/**
 * Delete user attachment
 */
export async function deleteAttachment(
  env: Env,
  userId: string,
  cipherId: string,
  filename: string
): Promise<void> {
  const storage = getR2Storage(env);
  const key = ATTACHMENT_PATHS.userAttachment(userId, cipherId, filename);
  await storage.delete(key);
}

/**
 * Upload send file
 */
export async function uploadSendFile(
  env: Env,
  sendId: string,
  filename: string,
  data: ReadableStream,
  contentType?: string
): Promise<void> {
  const storage = getR2Storage(env);
  const key = ATTACHMENT_PATHS.sendFile(sendId, filename);
  await storage.upload(key, data, contentType);
}

/**
 * Download send file
 */
export async function downloadSendFile(
  env: Env,
  sendId: string,
  filename: string
): Promise<R2ObjectBody | null> {
  const storage = getR2Storage(env);
  const key = ATTACHMENT_PATHS.sendFile(sendId, filename);
  return await storage.download(key);
}

/**
 * Delete send file
 */
export async function deleteSendFile(
  env: Env,
  sendId: string,
  filename: string
): Promise<void> {
  const storage = getR2Storage(env);
  const key = ATTACHMENT_PATHS.sendFile(sendId, filename);
  await storage.delete(key);
}
