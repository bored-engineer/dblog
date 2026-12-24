// Package awsclient manages AWS SDK v2 configurations, cross-account STS
// role assumption, Organizations account enumeration, and EC2 region discovery.
package awsclient

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/organizations"
	orgtypes "github.com/aws/aws-sdk-go-v2/service/organizations/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// AccountMode controls which AWS accounts are discovered.
type AccountMode string

const (
	AccountModeSelf         AccountMode = "self"
	AccountModeExplicit     AccountMode = "explicit"
	AccountModeOrganization AccountMode = "organization"
)

// RegionMode controls which AWS regions are discovered.
type RegionMode string

const (
	RegionModeSelf     RegionMode = "self"
	RegionModeExplicit RegionMode = "explicit"
	RegionModeAll      RegionMode = "all"
)

// CrossAccountConfig describes how to assume roles in target AWS accounts.
type CrossAccountConfig struct {
	// SelfAccountID is the AWS account ID running this process. Requests for
	// SelfAccountID use the base credentials directly without AssumeRole.
	SelfAccountID string
	// RoleName is the IAM role name to assume in remote accounts
	// (e.g. "dblog-rds-log-reader").
	RoleName string
	// ExternalID is an optional sts:ExternalId passed to AssumeRole.
	ExternalID string
	// Partition is the AWS partition ("aws", "aws-us-gov", "aws-cn"). Defaults to "aws".
	Partition string
}

// ConfigProvider returns an aws.Config scoped to a specific (account, region).
type ConfigProvider interface {
	ForAccountRegion(ctx context.Context, accountID, region string) (aws.Config, error)
}

// Factory caches per-account STS AssumeRole credentials and produces regional
// aws.Config copies on demand.
type Factory struct {
	base aws.Config
	cfg  CrossAccountConfig
	sts  *sts.Client

	mu    sync.Mutex
	creds map[string]aws.CredentialsProvider
}

// NewFactory creates a Factory backed by base and optional cross-account settings.
func NewFactory(base aws.Config, cfg CrossAccountConfig) *Factory {
	if cfg.Partition == "" {
		cfg.Partition = "aws"
	}
	return &Factory{
		base:  base,
		cfg:   cfg,
		sts:   sts.NewFromConfig(base),
		creds: make(map[string]aws.CredentialsProvider),
	}
}

// ResolveSelfAccount queries STS GetCallerIdentity if SelfAccountID is not set.
func (f *Factory) ResolveSelfAccount(ctx context.Context) (string, error) {
	if f.cfg.SelfAccountID != "" {
		return f.cfg.SelfAccountID, nil
	}
	out, err := f.sts.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return "", fmt.Errorf("sts GetCallerIdentity: %w", err)
	}
	f.cfg.SelfAccountID = aws.ToString(out.Account)
	return f.cfg.SelfAccountID, nil
}

// ForAccountRegion returns an aws.Config configured for accountID and region.
func (f *Factory) ForAccountRegion(ctx context.Context, accountID, region string) (aws.Config, error) {
	out := f.base.Copy()
	if region != "" {
		out.Region = region
	}
	if accountID == "" || accountID == f.cfg.SelfAccountID {
		return out, nil
	}
	if f.cfg.RoleName == "" {
		return aws.Config{}, fmt.Errorf("cannot access remote account %s: CrossAccountRoleName is empty", accountID)
	}

	f.mu.Lock()
	cp, ok := f.creds[accountID]
	if !ok {
		roleARN := fmt.Sprintf("arn:%s:iam::%s:role/%s", f.cfg.Partition, accountID, strings.TrimPrefix(f.cfg.RoleName, "/"))
		cp = aws.NewCredentialsCache(stscreds.NewAssumeRoleProvider(f.sts, roleARN, func(o *stscreds.AssumeRoleOptions) {
			o.RoleSessionName = "dblog-rds-ingest"
			if f.cfg.ExternalID != "" {
				o.ExternalID = aws.String(f.cfg.ExternalID)
			}
		}))
		f.creds[accountID] = cp
	}
	f.mu.Unlock()

	out.Credentials = cp
	return out, nil
}

// OrganizationsAPI is the subset of Organizations used for account discovery.
type OrganizationsAPI interface {
	ListAccounts(ctx context.Context, params *organizations.ListAccountsInput, optFns ...func(*organizations.Options)) (*organizations.ListAccountsOutput, error)
}

// EC2RegionsAPI is the subset of EC2 used for region discovery.
type EC2RegionsAPI interface {
	DescribeRegions(ctx context.Context, params *ec2.DescribeRegionsInput, optFns ...func(*ec2.Options)) (*ec2.DescribeRegionsOutput, error)
}

// EnumerateAccounts returns the deduplicated, sorted list of target AWS account IDs.
func EnumerateAccounts(ctx context.Context, mode AccountMode, selfAccount string, explicit, exclude []string, orgClient OrganizationsAPI) ([]string, error) {
	excluded := make(map[string]bool, len(exclude))
	for _, id := range exclude {
		if id = strings.TrimSpace(id); id != "" {
			excluded[id] = true
		}
	}

	var raw []string
	switch mode {
	case AccountModeSelf, "":
		if selfAccount == "" {
			return nil, fmt.Errorf("self account ID is required for mode %q", mode)
		}
		raw = []string{selfAccount}
	case AccountModeExplicit:
		raw = explicit
	case AccountModeOrganization:
		if orgClient == nil {
			return nil, fmt.Errorf("organizations client is required for organization account mode")
		}
		p := organizations.NewListAccountsPaginator(orgClient, &organizations.ListAccountsInput{})
		for p.HasMorePages() {
			page, err := p.NextPage(ctx)
			if err != nil {
				return nil, fmt.Errorf("organizations ListAccounts: %w", err)
			}
			for _, acct := range page.Accounts {
				if acct.Status == orgtypes.AccountStatusActive && acct.Id != nil {
					raw = append(raw, *acct.Id)
				}
			}
		}
	default:
		return nil, fmt.Errorf("unsupported account mode %q", mode)
	}

	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, id := range raw {
		id = strings.TrimSpace(id)
		if id == "" || excluded[id] || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	sort.Strings(out)
	return out, nil
}

// EnumerateRegions returns the deduplicated, sorted list of target AWS regions.
func EnumerateRegions(ctx context.Context, mode RegionMode, selfRegion string, explicit []string, ec2Client EC2RegionsAPI) ([]string, error) {
	var raw []string
	switch mode {
	case RegionModeSelf, "":
		if selfRegion == "" {
			return nil, fmt.Errorf("self region is required for mode %q", mode)
		}
		raw = []string{selfRegion}
	case RegionModeExplicit:
		raw = explicit
	case RegionModeAll:
		if ec2Client == nil {
			return nil, fmt.Errorf("ec2 client is required for all-regions mode")
		}
		out, err := ec2Client.DescribeRegions(ctx, &ec2.DescribeRegionsInput{
			AllRegions: aws.Bool(false), // Only opted-in / enabled regions
			Filters: []ec2types.Filter{
				{
					Name:   aws.String("opt-in-status"),
					Values: []string{"opt-in-not-required", "opted-in"},
				},
			},
		})
		if err != nil {
			return nil, fmt.Errorf("ec2 DescribeRegions: %w", err)
		}
		for _, r := range out.Regions {
			if r.RegionName != nil {
				raw = append(raw, *r.RegionName)
			}
		}
	default:
		return nil, fmt.Errorf("unsupported region mode %q", mode)
	}

	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, r := range raw {
		r = strings.TrimSpace(r)
		if r == "" || seen[r] {
			continue
		}
		seen[r] = true
		out = append(out, r)
	}
	sort.Strings(out)
	return out, nil
}

// SplitCSV splits a comma-separated string into trimmed non-empty elements.
func SplitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
