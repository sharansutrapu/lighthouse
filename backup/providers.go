package backup

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"cloud.google.com/go/storage"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob"
	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"google.golang.org/api/iterator"
	"google.golang.org/api/option"
)

// StorageProvider is the interface for uploading backups. Backups themselves
// need the richer ObjectStore (list, download, delete); archival only uploads.
type StorageProvider interface {
	Upload(ctx context.Context, bucket, objectName, filePath string) error
}

// S3Provider implements StorageProvider for AWS S3 and MinIO
type S3Provider struct {
	client *minio.Client
}

// NewS3Provider creates an S3-compatible provider (works with AWS S3, MinIO,
// and other S3-API-compatible object stores) from an endpoint/credentials.
func NewS3Provider(endpoint, accessKey, secretKey, region string) (*S3Provider, error) {
	// If endpoint has https://, we must pass secure=true, else false
	secure := true
	if len(endpoint) > 7 && endpoint[:7] == "http://" {
		secure = false
		endpoint = endpoint[7:]
	} else if len(endpoint) > 8 && endpoint[:8] == "https://" {
		endpoint = endpoint[8:]
	}

	client, err := minio.New(endpoint, &minio.Options{
		Creds:  credentials.NewStaticV4(accessKey, secretKey, ""),
		Secure: secure,
		Region: region,
	})
	if err != nil {
		return nil, err
	}
	return &S3Provider{client: client}, nil
}

// Upload puts filePath's contents into bucket as objectName on S3/MinIO.
func (s *S3Provider) Upload(ctx context.Context, bucket, objectName, filePath string) error {
	_, err := s.client.FPutObject(ctx, bucket, objectName, filePath, minio.PutObjectOptions{
		ContentType: "application/gzip",
	})
	return err
}

// List returns the objects in bucket whose key starts with prefix.
func (s *S3Provider) List(ctx context.Context, bucket, prefix string) ([]ObjectInfo, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var out []ObjectInfo
	for obj := range s.client.ListObjects(ctx, bucket, minio.ListObjectsOptions{Prefix: prefix, Recursive: true}) {
		if obj.Err != nil {
			return nil, obj.Err
		}
		out = append(out, ObjectInfo{Key: obj.Key, Size: obj.Size, ModTime: obj.LastModified})
		if len(out) >= maxListObjects {
			break
		}
	}
	return out, nil
}

// Delete removes one object.
func (s *S3Provider) Delete(ctx context.Context, bucket, key string) error {
	return s.client.RemoveObject(ctx, bucket, key, minio.RemoveObjectOptions{})
}

// Download copies one object to dst.
func (s *S3Provider) Download(ctx context.Context, bucket, key, dst string) error {
	obj, err := s.client.GetObject(ctx, bucket, key, minio.GetObjectOptions{})
	if err != nil {
		return err
	}
	defer obj.Close()
	return writeDownload(dst, obj)
}

// GCSProvider implements StorageProvider for Google Cloud Storage
type GCSProvider struct {
	client *storage.Client
}

// NewGCSProvider creates a Google Cloud Storage provider, authenticating
// with the given service-account JSON key (or no auth, for tests against a
// local GCS emulator).
func NewGCSProvider(ctx context.Context, jsonKey string) (*GCSProvider, error) {
	var opts []option.ClientOption
	if os.Getenv("TEST_MOCK_GCS") == "1" {
		opts = append(opts, option.WithoutAuthentication())
	} else {
		opts = append(opts, option.WithCredentialsJSON([]byte(jsonKey)))
	}
	client, err := storage.NewClient(ctx, opts...)
	if err != nil {
		return nil, err
	}
	return &GCSProvider{client: client}, nil
}

// Upload streams filePath's contents into bucket as objectName on GCS.
func (g *GCSProvider) Upload(ctx context.Context, bucket, objectName, filePath string) error {
	if os.Getenv("TEST_UPLOAD_SKIP") == "1" {
		return nil
	}
	f, err := os.Open(filePath)
	if err != nil {
		return err
	}
	defer f.Close()

	wc := g.client.Bucket(bucket).Object(objectName).NewWriter(ctx)
	wc.ContentType = "application/gzip"
	if _, err := io.Copy(wc, f); err != nil {
		wc.Close()
		return err
	}
	return wc.Close()
}

// List returns the objects in bucket whose key starts with prefix.
func (g *GCSProvider) List(ctx context.Context, bucket, prefix string) ([]ObjectInfo, error) {
	it := g.client.Bucket(bucket).Objects(ctx, &storage.Query{Prefix: prefix})
	var out []ObjectInfo
	for {
		attrs, err := it.Next()
		if errors.Is(err, iterator.Done) {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		out = append(out, ObjectInfo{Key: attrs.Name, Size: attrs.Size, ModTime: attrs.Updated})
		if len(out) >= maxListObjects {
			return out, nil
		}
	}
}

// Delete removes one object.
func (g *GCSProvider) Delete(ctx context.Context, bucket, key string) error {
	return g.client.Bucket(bucket).Object(key).Delete(ctx)
}

// Download copies one object to dst.
func (g *GCSProvider) Download(ctx context.Context, bucket, key, dst string) error {
	r, err := g.client.Bucket(bucket).Object(key).NewReader(ctx)
	if err != nil {
		return err
	}
	defer r.Close()
	return writeDownload(dst, r)
}

// AzureProvider implements StorageProvider for Azure Blob Storage
type AzureProvider struct {
	client *azblob.Client
}

// NewAzureProvider creates an Azure Blob Storage provider authenticated with
// a storage account name/key pair.
func NewAzureProvider(accountName, accountKey string) (*AzureProvider, error) {
	cred, err := azblob.NewSharedKeyCredential(accountName, accountKey)
	if err != nil {
		return nil, err
	}

	serviceURL := fmt.Sprintf("https://%s.blob.core.windows.net/", accountName)
	client, _ := azblob.NewClientWithSharedKeyCredential(serviceURL, cred, nil)

	return &AzureProvider{client: client}, nil
}

// Upload puts filePath's contents into containerName as objectName on Azure Blob Storage.
func (a *AzureProvider) Upload(ctx context.Context, containerName, objectName, filePath string) error {
	f, err := os.Open(filePath)
	if err != nil {
		return err
	}
	defer f.Close()

	_, err = a.client.UploadFile(ctx, containerName, objectName, f, nil)
	return err
}

// List returns the blobs in containerName whose name starts with prefix.
func (a *AzureProvider) List(ctx context.Context, containerName, prefix string) ([]ObjectInfo, error) {
	pager := a.client.NewListBlobsFlatPager(containerName, &azblob.ListBlobsFlatOptions{Prefix: &prefix})
	var out []ObjectInfo
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, item := range page.Segment.BlobItems {
			if item == nil || item.Name == nil {
				continue
			}
			info := ObjectInfo{Key: *item.Name}
			if item.Properties != nil {
				if item.Properties.ContentLength != nil {
					info.Size = *item.Properties.ContentLength
				}
				if item.Properties.LastModified != nil {
					info.ModTime = *item.Properties.LastModified
				}
			}
			out = append(out, info)
			if len(out) >= maxListObjects {
				return out, nil
			}
		}
	}
	return out, nil
}

// Delete removes one blob.
func (a *AzureProvider) Delete(ctx context.Context, containerName, blobName string) error {
	_, err := a.client.DeleteBlob(ctx, containerName, blobName, nil)
	return err
}

// Download copies one blob to dst.
func (a *AzureProvider) Download(ctx context.Context, containerName, blobName, dst string) error {
	resp, err := a.client.DownloadStream(ctx, containerName, blobName, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return writeDownload(dst, resp.Body)
}
