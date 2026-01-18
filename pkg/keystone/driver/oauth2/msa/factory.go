package msa

import (
	"log"

	api "yunion.io/x/onecloud/pkg/apis/identity"
	"yunion.io/x/onecloud/pkg/keystone/driver/oauth2"
)

type SMsaDriverFactory  struct {}

func (drv SMsaDriverFactory) NewDriver(appId string, secret string) oauth2.IOAuth2Driver {
	log.Printf("Msa Driver Factory New Driver url is ")
    return NewMsaOAuth2Driver(appId, secret)
}
func (drv SMsaDriverFactory) TemplateName() string {
    return api.IdpTemplateMsaIAM
}
func (drv SMsaDriverFactory) IdpAttributeOptions() api.SIdpAttributeOptions {
   	return api.SIdpAttributeOptions{
		UserNameAttribute:        "user_name",
		UserIdAttribute:          "user_id",
		UserDisplaynameAttribtue: "name",
		UserEmailAttribute:       "email",
		UserMobileAttribute:      "mobile",
	}
}
func (drv SMsaDriverFactory) ValidateConfig(conf api.SOAuth2IdpConfigOptions) error {
	log.Printf("Msa Driver Factory Validate Config")	
	// api.ValidateMsaConfig(conf)
	// conf
	
	return nil
}
func init() {
	oauth2.Register(&SMsaDriverFactory{})
}
