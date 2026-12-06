package storecrypt

import (
	"fmt"
	"net/url"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

type S3Config struct {
	EndpointURL     string
	AccessKeyID     string
	SecretAccessKey string
	Bucket          string
	Region          string
	UsePathStyle    bool
	// DisableSSL skips TLS certificate verification. The connection still uses
	// HTTPS when the endpoint URL has the https:// scheme.
	DisableSSL bool
}

type S3Client struct {
	client *minio.Client
	bucket string
}

// NewS3Client initializes the S3 client and sets up the bucket name
func NewS3Client(s3Config *S3Config) (*S3Client, error) {
	endpoint, err := url.Parse(s3Config.EndpointURL)
	if err != nil {
		return nil, fmt.Errorf("parse s3 endpoint url %q: %w", s3Config.EndpointURL, err)
	}
	if endpoint.Host == "" {
		return nil, fmt.Errorf("s3 endpoint url %q has no host", s3Config.EndpointURL)
	}

	lookup := minio.BucketLookupAuto
	if s3Config.UsePathStyle {
		lookup = minio.BucketLookupPath
	}

	secure := endpoint.Scheme == "https"
	transport, err := minio.DefaultTransport(secure)
	if err != nil {
		return nil, fmt.Errorf("create s3 transport: %w", err)
	}
	if secure {
		transport.TLSClientConfig.InsecureSkipVerify = s3Config.DisableSSL
	}

	client, err := minio.New(endpoint.Host, &minio.Options{
		Creds:        credentials.NewStaticV4(s3Config.AccessKeyID, s3Config.SecretAccessKey, ""),
		Secure:       secure,
		Region:       s3Config.Region,
		BucketLookup: lookup,
		Transport:    transport,
	})
	if err != nil {
		return nil, fmt.Errorf("create s3 client: %w", err)
	}

	return &S3Client{
		client: client,
		bucket: s3Config.Bucket,
	}, nil
}

func (c *S3Client) Client() *minio.Client {
	return c.client
}

func (c *S3Client) Bucket() string {
	return c.bucket
}
