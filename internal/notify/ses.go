package notify

import (
	"context"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/sesv2"
	"github.com/aws/aws-sdk-go-v2/service/sesv2/types"
	"github.com/aws/smithy-go/logging"
)

// SES sends messages through the Amazon SES v2 API (HTTPS, no SMTP).
//
// Credentials: when AccessKeyID and SecretAccessKey are empty, the standard
// AWS chain is used — environment variables, ~/.aws, and on EC2 the
// instance role, which avoids storing any secret on the server.
type SES struct {
	Region          string
	From            string
	To              []string
	AccessKeyID     string
	SecretAccessKey string
	// Endpoint overrides the SES endpoint (tests only).
	Endpoint string
}

func (s SES) Name() string { return "ses" }

func (s SES) Send(ctx context.Context, m Message) error {
	opts := []func(*awsconfig.LoadOptions) error{
		awsconfig.WithRegion(s.Region),
		// The SDK logs warnings (e.g. IMDS fallbacks) straight to stderr;
		// failures are reported through the returned error instead.
		awsconfig.WithLogger(logging.Nop{}),
	}
	if s.AccessKeyID != "" {
		opts = append(opts, awsconfig.WithCredentialsProvider(
			credentials.NewStaticCredentialsProvider(s.AccessKeyID, s.SecretAccessKey, "")))
	}
	cfg, err := awsconfig.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return fmt.Errorf("ses: %w", err)
	}
	client := sesv2.NewFromConfig(cfg, func(o *sesv2.Options) {
		if s.Endpoint != "" {
			o.BaseEndpoint = aws.String(s.Endpoint)
		}
	})

	utf8 := aws.String("UTF-8")
	_, err = client.SendEmail(ctx, &sesv2.SendEmailInput{
		FromEmailAddress: aws.String(s.From),
		Destination:      &types.Destination{ToAddresses: s.To},
		Content: &types.EmailContent{Simple: &types.Message{
			Subject: &types.Content{Data: aws.String("[wpatrol] " + m.Headline()), Charset: utf8},
			Body:    &types.Body{Text: &types.Content{Data: aws.String(emailBody(m)), Charset: utf8}},
		}},
	})
	if err != nil {
		return fmt.Errorf("ses: %s", sesHint(err))
	}
	return nil
}

// sesHint adds a suggestion to the most common SES errors.
func sesHint(err error) string {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "failed to retrieve credentials"), strings.Contains(msg, "no EC2 IMDS role found"):
		return msg + " (no AWS credentials: set access_key_id/secret_access_key, or attach an IAM role to the instance)"
	case strings.Contains(msg, "Email address is not verified"), strings.Contains(msg, "MessageRejected"):
		return msg + " (verify the sender identity in SES; while the account is in the SES sandbox, recipients must be verified too)"
	case strings.Contains(msg, "AccessDenied"):
		return msg + " (the IAM identity needs the ses:SendEmail permission)"
	}
	return msg
}
