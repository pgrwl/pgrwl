package storecrypt

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"

	"github.com/minio/minio-go/v7"
)

const (
	MinS3PartSize     int64 = 5 * 1024 * 1024
	MaxS3PartSize     int64 = 5 * 1024 * 1024 * 1024
	DefaultS3PartSize int64 = 16 * 1024 * 1024
	DefaultS3Conc           = 2
	MaxS3UploadParts  int64 = 10000

	// MultipartDefaultPartSizeBytes is used for large unknown-size streams
	// such as base backups. 256 MiB x 10000 parts = ~2.44 TiB max object.
	MultipartDefaultPartSizeBytes = 256 * 1024 * 1024
)

type S3Options struct {
	PartSizeBytes int64
}

type s3Storage struct {
	client         *minio.Client
	bucket         string
	prefix         string
	streamPartSize int64 // part size for the streaming multipart path
}

var _ Storage = &s3Storage{}

func NewS3Storage(client *minio.Client, bucket, prefix string) Storage {
	return NewS3StorageWithOptions(client, bucket, prefix, S3Options{})
}

func NewS3StorageWithOptions(client *minio.Client, bucket, prefix string, opts S3Options) Storage {
	// streamPartSize: the part size used when the reader has unknown size
	// (e.g. after compression/encryption wraps it in an io.Pipe).
	streamPartSize := opts.PartSizeBytes
	if streamPartSize <= 0 {
		streamPartSize = MultipartDefaultPartSizeBytes
	}

	return &s3Storage{
		client:         client,
		bucket:         bucket,
		prefix:         cleanS3Prefix(prefix),
		streamPartSize: normalizeS3PartSize(streamPartSize),
	}
}

func (s *s3Storage) logf() *slog.Logger {
	return slog.Default().With(
		slog.String("component", "storage-s3"),
		slog.String("bucket", s.bucket),
	)
}

func (s *s3Storage) Put(ctx context.Context, remotePath string, r io.Reader) error {
	fullPath := s.fullPath(remotePath)

	size := int64(-1)
	opts := minio.PutObjectOptions{PartSize: uint64(s.streamPartSize)} //nolint:gosec // normalizeS3PartSize keeps it positive

	if f, ok := isSeekable(r); ok {
		if st, err := f.Stat(); err == nil {
			size = st.Size()
			opts.PartSize = uint64(chooseUploadPartSize(size)) //nolint:gosec // always positive
			opts.NumThreads = DefaultS3Conc
			if _, err := f.Seek(0, io.SeekStart); err != nil {
				return fmt.Errorf("seek file for %q: %w", fullPath, err)
			}
		}
	}

	s.logf().DebugContext(ctx, "put object",
		slog.String("path", remotePath),
		slog.String("s3_key", fullPath),
		slog.Int64("size_bytes", size),
		slog.Uint64("part_size_bytes", opts.PartSize),
	)

	if _, err := s.client.PutObject(ctx, s.bucket, fullPath, r, size, opts); err != nil {
		return fmt.Errorf("s3 upload %q: %w", fullPath, err)
	}
	return nil
}

func (s *s3Storage) Get(ctx context.Context, remotePath string) (io.ReadCloser, error) {
	remotePath = s.fullPath(remotePath)

	obj, err := s.client.GetObject(ctx, s.bucket, remotePath, minio.GetObjectOptions{})
	if err != nil {
		return nil, fmt.Errorf("failed to read object from S3: %w", err)
	}
	// GetObject is lazy; Stat sends the request so a missing object fails here
	// rather than on the caller's first Read.
	if _, err := obj.Stat(); err != nil {
		_ = obj.Close()
		return nil, fmt.Errorf("failed to read object from S3: %w", err)
	}
	return obj, nil
}

func (s *s3Storage) List(ctx context.Context, remotePath string) ([]FileInfo, error) {
	fullPath := s3DirPrefix(s.fullPath(remotePath))
	var objects []FileInfo

	for obj := range s.client.ListObjects(ctx, s.bucket, minio.ListObjectsOptions{
		Prefix:    fullPath,
		Recursive: true,
	}) {
		if obj.Err != nil {
			return nil, fmt.Errorf("failed to list objects: %w", obj.Err)
		}
		objects = append(objects, FileInfo{
			Path:    s.relativeKey(obj.Key),
			ModTime: obj.LastModified,
			Size:    obj.Size,
		})
	}

	return objects, nil
}

func (s *s3Storage) Delete(ctx context.Context, remotePath string) error {
	return s.client.RemoveObject(ctx, s.bucket, s.fullPath(remotePath), minio.RemoveObjectOptions{})
}

func (s *s3Storage) DeleteDir(ctx context.Context, remotePath string) error {
	err := s.deleteAllVersions(ctx, remotePath)
	if err != nil {
		return err
	}
	return s.Delete(ctx, remotePath)
}

func (s *s3Storage) deleteAllVersions(ctx context.Context, remotePath string) error {
	prefix := s.fullPath(remotePath)
	if prefix != "" && !endsWithSlash(prefix) {
		prefix += "/"
	}

	var toDelete []minio.ObjectInfo
	for obj := range s.client.ListObjects(ctx, s.bucket, minio.ListObjectsOptions{
		Prefix:       prefix,
		Recursive:    true,
		WithVersions: true,
	}) {
		if obj.Err != nil {
			return fmt.Errorf("list object versions: %w", obj.Err)
		}
		toDelete = append(toDelete, obj)
	}

	objectsCh := make(chan minio.ObjectInfo, len(toDelete))
	for i := range toDelete {
		objectsCh <- toDelete[i]
	}
	close(objectsCh)

	var firstErr error
	for res := range s.client.RemoveObjectsWithResult(ctx, s.bucket, objectsCh, minio.RemoveObjectsOptions{}) {
		if res.Err != nil && firstErr == nil {
			firstErr = fmt.Errorf("delete versions: %w", res.Err)
		}
	}
	return firstErr
}

func (s *s3Storage) Exists(ctx context.Context, remotePath string) (bool, error) {
	remotePath = s.fullPath(remotePath)

	_, err := s.client.StatObject(ctx, s.bucket, remotePath, minio.StatObjectOptions{})
	if err != nil {
		if minio.ToErrorResponse(err).StatusCode == http.StatusNotFound {
			return false, nil
		}
		return false, err
	}
	return true, nil // S3 has no dirs, so it's a valid file
}

func (s *s3Storage) ListTopLevelDirs(ctx context.Context, prefix string) (map[string]bool, error) {
	remotePath := s.fullPath(prefix)
	if !endsWithSlash(remotePath) {
		remotePath += "/"
	}

	// Non-recursive listing groups keys by "/" and reports each group as a
	// key ending in "/" (S3 common prefixes).
	prefixes := make(map[string]bool)
	for obj := range s.client.ListObjects(ctx, s.bucket, minio.ListObjectsOptions{
		Prefix:    remotePath,
		Recursive: false,
	}) {
		if obj.Err != nil {
			return nil, fmt.Errorf("failed to list objects in bucket: %w", obj.Err)
		}
		if !endsWithSlash(obj.Key) {
			continue
		}
		prefixes[s.relativeKey(strings.TrimSuffix(obj.Key, "/"))] = true
	}

	return prefixes, nil
}

func (s *s3Storage) Rename(ctx context.Context, oldRemotePath, newRemotePath string) error {
	srcKey := s.fullPath(oldRemotePath)
	dstKey := s.fullPath(newRemotePath)

	if srcKey == dstKey {
		return nil
	}

	_, err := s.client.CopyObject(ctx,
		minio.CopyDestOptions{Bucket: s.bucket, Object: dstKey},
		minio.CopySrcOptions{Bucket: s.bucket, Object: srcKey},
	)
	if err != nil {
		return fmt.Errorf("copy object %q -> %q: %w", srcKey, dstKey, err)
	}

	// Delete source object (only latest version if bucket is versioned)
	err = s.client.RemoveObject(ctx, s.bucket, srcKey, minio.RemoveObjectOptions{})
	if err != nil {
		return fmt.Errorf("delete source after copy %q: %w", srcKey, err)
	}

	return nil
}
