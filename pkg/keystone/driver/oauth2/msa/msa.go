package msa

import (
	"context"
	"fmt"
	"log"
	"net/http"

	"yunion.io/x/jsonutils"
	"yunion.io/x/pkg/errors"
	"yunion.io/x/pkg/util/httputils"

	"yunion.io/x/onecloud/pkg/keystone/driver/oauth2"
)

type sAccessTokenInput struct {
	GrantType    string `json:"grant_type"`
	Code         string `json:"code,omitempty"`
	ClientId     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	RedirectUri  string `json:"redirect_uri,omitempty"`
	Username     string `json:"username,omitempty"`
	Password     string `json:"password,omitempty"`
}

type sAccessTokenData struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int64  `json:"expires_in"`
	Scope        string `json:"scope"`
	Jti          string `json:"jti"`
}

type sCheckTokenData struct {
	Active   bool   `json:"active"`
	Exp      int64  `json:"exp"`
	UserName string `json:"user_name"`
	Jti      string `json:"jti"`
	ClientId string `json:"client_id"`
	Scope    []string `json:"scope"`
}

type sUserInfoData struct {
	Name   string `json:"name"`
	Email  string `json:"email"`
	Mobile string `json:"mobile"`
	UserId string `json:"user_id"`
}

type sAppTokenInput struct {
	ClientId     string            `json:"client_id"`
	GrantType    string            `json:"grant_type"`
	ClientSecret string            `json:"client_secret"`
	Map          map[string]string `json:"map"`
}

type sAppTokenData struct {
	AccessToken string `json:"access_token"`
	SecretToken string `json:"secret_token"`
	Code        int    `json:"code"`
	ExpiresIn   int64  `json:"expires_in"`
	Msg         string `json:"msg"`
}

type sRoleResponse struct {
	Code int         `json:"code"`
	Data []sRoleData `json:"data"`
	Msg  string      `json:"msg"`
}

type sRoleData struct {
	Id              string `json:"id"`
	Name            string `json:"name"`
	SuperId         string `json:"super_id"`
	SuperName       string `json:"super_name"`
	Note            string `json:"note"`
	State           int    `json:"state"`
	Memo1           string `json:"memo1"`
	IsParent        bool   `json:"isParent"`
	LastTime        int64  `json:"lastTime"`
	ParentNameGuide string `json:"parentNameGuide"`
}

type SMsaOAuth2Driver struct {
	// authurl string
	oauth2.SOAuth2BaseDriver
}

func (s *SMsaOAuth2Driver) Sync(ctx context.Context, idpId string) error {
	// TODO: implement sync roles
	return nil
}

// Authenticate implements oauth2.IOAuth2Driver.
func (s *SMsaOAuth2Driver) Authenticate(ctx context.Context, code string) (map[string][]string, error) {
	// Get access token using authorization code
	log.Printf("Msa OAuth2 Driver Authenticate code is %s", code)
	tokenData, err := s.fetchAccessToken(ctx, code)
	if err != nil {
		return nil, errors.Wrap(err, "fetch access token")
	}

	// Check token
	checkData, err := s.checkToken(ctx, tokenData.AccessToken)
	if err != nil {
		return nil, errors.Wrap(err, "check token")
	}

	// Get app token for role access
	appTokenData, err := s.fetchAppToken(ctx)
	if err != nil {
		return nil, errors.Wrap(err, "fetch app token")
	}

	// Get user info
	userInfo, err := s.fetchUserInfo(ctx, tokenData.AccessToken)
	if err != nil {
		return nil, errors.Wrap(err, "fetch user info")
	}

	// Get user roles
	userRoles, err := s.fetchUserRoles(ctx, appTokenData.AccessToken, checkData.UserName)
	if err != nil {
		return nil, errors.Wrap(err, "fetch user roles")
	}

	ret := make(map[string][]string)
	ret["user_name"] = []string{checkData.UserName}
	ret["user_id"] = []string{userInfo.UserId}
	ret["name"] = []string{userInfo.Name}
	ret["email"] = []string{userInfo.Email}
	ret["mobile"] = []string{userInfo.Mobile}
	if len(userRoles.Data) > 0 {
		roles := make([]string, len(userRoles.Data))
		for i, role := range userRoles.Data {
			roles[i] = role.Name
		}
		ret["roles"] = roles
	}
	return ret, nil
}

// GetSsoRedirectUri implements oauth2.IOAuth2Driver.
func (s *SMsaOAuth2Driver) GetSsoRedirectUri(ctx context.Context, callbackUrl string, state string) (string, error) {
	// Assume MSA supports standard OAuth2 authorize endpoint
	endpoint := "http://10.25.0.17/bit-msa-sso/oauth/authorize"
	params := map[string]string{
		"response_type": "code",
		"client_id":     s.AppId,
		"redirect_uri":  callbackUrl,
		"state":         state,
	}
	url := fmt.Sprintf("%s?response_type=%s&client_id=%s&redirect_uri=%s&state=%s",
		endpoint, params["response_type"], params["client_id"], params["redirect_uri"], params["state"])
	return url, nil
}

func NewMsaOAuth2Driver(appId string, secret string) oauth2.IOAuth2Driver {
	drv := &SMsaOAuth2Driver{
		// authurl: authurl,
		SOAuth2BaseDriver: oauth2.SOAuth2BaseDriver{
			AppId:  appId,
			Secret: secret,
		},
	}
	return drv
}

func (s *SMsaOAuth2Driver) fetchAccessToken(ctx context.Context, code string) (*sAccessTokenData, error) {
	// Hardcode endpoint for testing
	endpoint := "http://10.25.0.17/bit-msa-sso/oauth/token"
	url := fmt.Sprintf("%s?grant_type=authorization_code&code=%s&client_id=%s&client_secret=%s",
		endpoint, code, s.AppId, s.Secret)
	httpclient := httputils.GetDefaultClient()
	_, resp, err := httputils.JSONRequest(httpclient, ctx, httputils.GET, url, nil, nil, false)
	if err != nil {
		return nil, errors.Wrap(err, "request access token")
	}
	data := sAccessTokenData{}
	err = resp.Unmarshal(&data)
	if err != nil {
		return nil, errors.Wrap(err, "unmarshal access token")
	}
	return &data, nil
}

func (s *SMsaOAuth2Driver) checkToken(ctx context.Context, token string) (*sCheckTokenData, error) {
	// Hardcode endpoint for testing
	endpoint := "http://10.25.0.17/bit-msa-sso/oauth/check_token"
	httpclient := httputils.GetDefaultClient()
	url := fmt.Sprintf("%s?token=%s", endpoint, token)
	_, resp, err := httputils.JSONRequest(httpclient, ctx, httputils.GET, url, nil, nil, false)
	if err != nil {
		return nil, errors.Wrap(err, "request check token")
	}
	data := sCheckTokenData{}
	err = resp.Unmarshal(&data)
	if err != nil {
		return nil, errors.Wrap(err, "unmarshal check token")
	}
	return &data, nil
}

func (s *SMsaOAuth2Driver) fetchUserInfo(ctx context.Context, token string) (*sUserInfoData, error) {
	// Hardcode endpoint for testing
	endpoint := "http://10.25.0.17/bit-msa-sso/oauth/userinfo"
	httpclient := httputils.GetDefaultClient()
	header := http.Header{}
	header.Set("Authorization", "Bearer "+token)
	_, resp, err := httputils.JSONRequest(httpclient, ctx, httputils.GET, endpoint, header, nil, false)
	if err != nil {
		return nil, errors.Wrap(err, "request user info")
	}
	data := sUserInfoData{}
	err = resp.Unmarshal(&data)
	if err != nil {
		return nil, errors.Wrap(err, "unmarshal user info")
	}
	return &data, nil
}

func (s *SMsaOAuth2Driver) fetchAppToken(ctx context.Context) (*sAppTokenData, error) {
	// Hardcode endpoint for testing
	endpoint := "http://10.25.0.17/bit-msa-sso/security/oauth/appToken"
	body := sAppTokenInput{
		ClientId:     s.AppId,
		GrantType:    "client",
		ClientSecret: s.Secret,
		Map:          map[string]string{},
	}
	httpclient := httputils.GetDefaultClient()
	_, resp, err := httputils.JSONRequest(httpclient, ctx, httputils.POST, endpoint, nil, jsonutils.Marshal(body), false)
	if err != nil {
		return nil, errors.Wrap(err, "request app token")
	}
	data := sAppTokenData{}
	err = resp.Unmarshal(&data)
	if err != nil {
		return nil, errors.Wrap(err, "unmarshal app token")
	}
	return &data, nil
}

func (s *SMsaOAuth2Driver) fetchRoles(ctx context.Context, token string, pageNum, pageSize int) (*sRoleResponse, error) {
	// Hardcode endpoint for testing
	endpoint := fmt.Sprintf("http://10.25.0.17/bit-msa-pasm-api/service/v1/roles/getAllRoleList/pagenum/%d/pagesize/%d", pageNum, pageSize)
	httpclient := httputils.GetDefaultClient()
	header := http.Header{}
	header.Set("Authorization", token)
	_, resp, err := httputils.JSONRequest(httpclient, ctx, httputils.GET, endpoint, header, nil, false)
	if err != nil {
		return nil, errors.Wrap(err, "request roles")
	}
	data := sRoleResponse{}
	err = resp.Unmarshal(&data)
	if err != nil {
		return nil, errors.Wrap(err, "unmarshal roles")
	}
	return &data, nil
}

func (s *SMsaOAuth2Driver) fetchUserRoles(ctx context.Context, token string, account string) (*sRoleResponse, error) {
	// Hardcode endpoint for testing
	endpoint := fmt.Sprintf("http://10.25.0.17/bit-msa-pasm-api/service/v1/roles/get-roles-by-account/account/%s", account)
	httpclient := httputils.GetDefaultClient()
	header := http.Header{}
	header.Set("Authorization", token)
	_, resp, err := httputils.JSONRequest(httpclient, ctx, httputils.GET, endpoint, header, nil, false)
	if err != nil {
		return nil, errors.Wrap(err, "request user roles")
	}
	data := sRoleResponse{}
	err = resp.Unmarshal(&data)
	if err != nil {
		return nil, errors.Wrap(err, "unmarshal user roles")
	}
	return &data, nil
}
