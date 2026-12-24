package awsclient_test

import (
	"context"
	"reflect"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/organizations"
	orgtypes "github.com/aws/aws-sdk-go-v2/service/organizations/types"
	"github.com/bored-engineer/dblog/cloud/aws/awsclient"
)

type fakeOrg struct {
	accounts []orgtypes.Account
}

func (f *fakeOrg) ListAccounts(_ context.Context, _ *organizations.ListAccountsInput, _ ...func(*organizations.Options)) (*organizations.ListAccountsOutput, error) {
	return &organizations.ListAccountsOutput{Accounts: f.accounts}, nil
}

type fakeEC2 struct {
	regions []string
}

func (f *fakeEC2) DescribeRegions(_ context.Context, _ *ec2.DescribeRegionsInput, _ ...func(*ec2.Options)) (*ec2.DescribeRegionsOutput, error) {
	out := &ec2.DescribeRegionsOutput{}
	for _, r := range f.regions {
		out.Regions = append(out.Regions, ec2types.Region{RegionName: aws.String(r)})
	}
	return out, nil
}

func TestEnumerateAccounts(t *testing.T) {
	ctx := context.Background()

	got, err := awsclient.EnumerateAccounts(ctx, awsclient.AccountModeSelf, "111111111111", nil, nil, nil)
	if err != nil || !reflect.DeepEqual(got, []string{"111111111111"}) {
		t.Fatalf("self mode = %v, %v", got, err)
	}

	got, err = awsclient.EnumerateAccounts(ctx, awsclient.AccountModeExplicit, "111111111111", []string{"222222222222", "111111111111", "333333333333"}, []string{"222222222222"}, nil)
	if err != nil || !reflect.DeepEqual(got, []string{"111111111111", "333333333333"}) {
		t.Fatalf("explicit mode = %v, %v", got, err)
	}

	org := &fakeOrg{accounts: []orgtypes.Account{
		{Id: aws.String("333333333333"), Status: orgtypes.AccountStatusActive},
		{Id: aws.String("444444444444"), Status: orgtypes.AccountStatusSuspended},
		{Id: aws.String("111111111111"), Status: orgtypes.AccountStatusActive},
	}}
	got, err = awsclient.EnumerateAccounts(ctx, awsclient.AccountModeOrganization, "111111111111", nil, []string{"333333333333"}, org)
	if err != nil || !reflect.DeepEqual(got, []string{"111111111111"}) {
		t.Fatalf("org mode = %v, %v", got, err)
	}
}

func TestEnumerateRegions(t *testing.T) {
	ctx := context.Background()

	got, err := awsclient.EnumerateRegions(ctx, awsclient.RegionModeSelf, "us-west-2", nil, nil)
	if err != nil || !reflect.DeepEqual(got, []string{"us-west-2"}) {
		t.Fatalf("self region = %v, %v", got, err)
	}

	got, err = awsclient.EnumerateRegions(ctx, awsclient.RegionModeAll, "us-west-2", nil, &fakeEC2{regions: []string{"us-west-2", "us-east-1"}})
	if err != nil || !reflect.DeepEqual(got, []string{"us-east-1", "us-west-2"}) {
		t.Fatalf("all regions = %v, %v", got, err)
	}
}
