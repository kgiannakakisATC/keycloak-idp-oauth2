package io.phasetwo.keycloak.oauth2idp;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.phasetwo.keycloak.oauth2idp.model.BrokeredUserProfile;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.UriInfo;
import java.net.URI;
import java.util.Optional;
import lombok.extern.jbosslog.JBossLog;
import org.keycloak.broker.oidc.AbstractOAuth2IdentityProvider;
import org.keycloak.broker.oidc.mappers.AbstractJsonUserAttributeMapper;
import org.keycloak.broker.provider.BrokeredIdentityContext;
import org.keycloak.broker.provider.IdentityBrokerException;
import org.keycloak.events.Details;
import org.keycloak.events.EventBuilder;
import org.keycloak.events.EventType;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.ScriptModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.scripting.EvaluatableScriptAdapter;
import org.keycloak.scripting.ScriptingProvider;
import org.keycloak.utils.StringUtil;

@JBossLog
public class OAuth2IdentityProvider
    extends AbstractOAuth2IdentityProvider<OAuth2ScriptedProviderConfig> {

  private static final ObjectMapper mapper = new ObjectMapper();

  public static final String DEFAULT_IDENTITY_SCRIPT = "script";
  private final String scriptCode;
  private final String logoutUrl;

  public OAuth2IdentityProvider(KeycloakSession session, OAuth2ScriptedProviderConfig config) {
    super(session, config);
    scriptCode = Optional.ofNullable(config.getIdentityScript()).orElse(DEFAULT_IDENTITY_SCRIPT);
    logoutUrl = Optional.ofNullable(config.getLogoutUrl()).orElse("");
  }

  @Override
  protected BrokeredIdentityContext doGetFederatedIdentity(String accessToken) {
    var scriptSource = getScriptCode();
    var realm = session.getContext().getRealm();
    ScriptingProvider scripting = session.getProvider(ScriptingProvider.class);
    ScriptModel scriptModel =
        scripting.createScript(
            realm.getId(),
            ScriptModel.TEXT_JAVASCRIPT,
            "oauth2-identity-script",
            scriptSource,
            null);

    EvaluatableScriptAdapter script = scripting.prepareEvaluatableScript(scriptModel);
    Object response = null;
    try {
      response =
          script.eval(
              (bindings) -> {
                bindings.put("realm", realm);
                bindings.put("accessToken", accessToken);
                bindings.put("session", session);
              });

    } catch (Exception ex) {
      log.error("Error during execution of Identity script", ex);
      throw new IdentityBrokerException("Could not obtain user profile from script.", ex);
    }

    if (!(response instanceof BrokeredUserProfile profile)) {
      throw new IdentityBrokerException("Script response must be instance of BrokeredUserProfile.");
    }

    logger.tracef("profile retrieved from identity script: %s", profile);

    JsonNode node = mapper.convertValue(profile, JsonNode.class);
    return extractIdentityFromProfile(null, node);
  }

  @Override
  protected BrokeredIdentityContext extractIdentityFromProfile(
      EventBuilder event, JsonNode profile) {
    var username = getJsonProperty(profile, "username");
    if (StringUtil.isNullOrEmpty(username)) {
      throw new IdentityBrokerException("BrokeredUserProfile username must not be null.");
    }

    BrokeredIdentityContext user = new BrokeredIdentityContext(username, getConfig());

    user.setUsername(username);
    user.setLastName(getJsonProperty(profile, "lastName"));
    user.setFirstName(getJsonProperty(profile, "firstName"));
    user.setEmail(getJsonProperty(profile, "email"));

    var mappingContext = profile.get("mappingContext");
    if (mappingContext != null) {
      AbstractJsonUserAttributeMapper.storeUserProfileForMapper(
          user, mappingContext, getConfig().getAlias());
    }

    return user;
  }

  @Override
  public Response keycloakInitiatedBrowserLogout(KeycloakSession session, UserSessionModel userSession,
      UriInfo uriInfo, RealmModel realm) {
    if (logoutUrl.startsWith("https://")) {

      new EventBuilder(realm, session, session.getContext().getConnection())
              .event(EventType.LOGOUT)
              .user(userSession.getUser())
              .session(userSession)
              .client(session.getContext().getClient())
              .detail(Details.REDIRECT_URI, logoutUrl)
              .success();

      session.sessions().removeUserSession(realm, userSession);
      return Response
                  .seeOther(URI.create(logoutUrl))
                  .build();
    }
    return null;
  }

  @Override
  protected String getDefaultScopes() {
    return ""; // no default scope
  }

  private String getScriptCode() {
    return scriptCode;
  }
}
