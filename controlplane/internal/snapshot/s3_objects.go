package snapshot

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"path"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
)

const maxSnapshotObjectSize = 32 << 20

// S3Objects stores immutable snapshot objects in an S3-compatible bucket.
// The client uses path-style addressing so local S3 gateways do not need
// wildcard DNS for bucket subdomains.
type S3Objects struct {
	client *s3.Client
	bucket string
}

func NewS3Objects(ctx context.Context, endpoint, region, bucket, accessKey, secretKey string, allowInsecureHTTP bool) (*S3Objects, error) {
	parsed, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil || parsed.Host == "" || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, errors.New("snapshot S3 endpoint must be an absolute HTTP(S) URL without userinfo, query, or fragment")
	}
	if parsed.Scheme == "http" && !isLoopbackHostname(parsed.Hostname()) && !allowInsecureHTTP {
		return nil, errors.New("plain HTTP snapshot S3 endpoint requires an explicit development/test override")
	}
	if region == "" || bucket == "" || accessKey == "" || secretKey == "" {
		return nil, errors.New("snapshot S3 region, bucket, and credentials are required")
	}
	config, err := awsconfig.LoadDefaultConfig(ctx,
		awsconfig.WithRegion(region),
		awsconfig.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(accessKey, secretKey, "")),
	)
	if err != nil {
		return nil, fmt.Errorf("configure snapshot S3 client: %w", err)
	}
	client := s3.NewFromConfig(config, func(options *s3.Options) {
		options.BaseEndpoint = aws.String(strings.TrimRight(parsed.String(), "/"))
		options.UsePathStyle = true
	})
	return &S3Objects{client: client, bucket: bucket}, nil
}

func (s *S3Objects) Get(ctx context.Context, key string) ([]byte, error) {
	if err := s.validate(key); err != nil {
		return nil, err
	}
	response, err := s.client.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(s.bucket), Key: aws.String(key)})
	if err != nil {
		return nil, fmt.Errorf("get snapshot object: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(response.Body, maxSnapshotObjectSize+1))
	if err != nil {
		return nil, fmt.Errorf("read snapshot object: %w", err)
	}
	if len(data) > maxSnapshotObjectSize {
		return nil, errors.New("snapshot object exceeds 32 MiB")
	}
	return data, nil
}

func (s *S3Objects) Put(ctx context.Context, key string, data []byte) error {
	if err := s.validate(key); err != nil {
		return err
	}
	if len(data) == 0 || len(data) > maxSnapshotObjectSize {
		return errors.New("snapshot object size is invalid")
	}
	if err := s.ensureBucket(ctx); err != nil {
		return err
	}
	_, err := s.client.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(s.bucket), Key: aws.String(key), Body: bytes.NewReader(data), ContentType: aws.String("application/json"), CacheControl: aws.String("no-store")})
	if err != nil {
		return fmt.Errorf("put snapshot object: %w", err)
	}
	return nil
}

func (s *S3Objects) Delete(ctx context.Context, key string) error {
	if err := s.validate(key); err != nil {
		return err
	}
	if _, err := s.client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(s.bucket), Key: aws.String(key)}); err != nil {
		return fmt.Errorf("delete snapshot object: %w", err)
	}
	return nil
}

func (s *S3Objects) ensureBucket(ctx context.Context) error {
	_, err := s.client.HeadBucket(ctx, &s3.HeadBucketInput{Bucket: aws.String(s.bucket)})
	if err == nil {
		return nil
	}
	var notFound *types.NotFound
	if !errors.As(err, &notFound) {
		return fmt.Errorf("check snapshot S3 bucket: %w", err)
	}
	if _, createErr := s.client.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String(s.bucket)}); createErr != nil {
		return fmt.Errorf("create snapshot S3 bucket: %w", createErr)
	}
	return nil
}

func (s *S3Objects) validate(key string) error {
	if s == nil || s.client == nil || s.bucket == "" || key == "" || len(key) > 1024 || strings.ContainsAny(key, "\\\x00\r\n") || path.Clean(key) != key || strings.HasPrefix(key, "/") {
		return errors.New("invalid snapshot object key")
	}
	for _, segment := range strings.Split(key, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return errors.New("invalid snapshot object key")
		}
	}
	return nil
}

func isLoopbackHostname(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
