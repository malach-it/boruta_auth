defmodule Boruta.Oauth.Authorization.AccessTokenTest do
  use Boruta.DataCase

  import Boruta.Factory
  import Boruta.Ecto.OauthMapper, only: [to_oauth_schema: 1]

  alias Boruta.Ecto.TokenStore
  alias Boruta.Oauth.Authorization.AccessToken
  alias Boruta.Oauth.Error
  alias Boruta.Oauth.Token

  describe "authorize/1 with value" do
    test "authorizes a cached access token" do
      access_token = cached(insert(:token, type: "access_token"))

      assert {:ok, %Token{type: "access_token"}} =
               AccessToken.authorize(value: access_token.value)
    end

    test "does not authorize a cached code" do
      code = cached(insert(:token, type: "code", refresh_token: nil))

      assert {:error, %Error{error: :invalid_access_token}} =
               AccessToken.authorize(value: code.value)
    end

    test "does not authorize a cached preauthorized code" do
      code = cached(insert(:token, type: "preauthorized_code", refresh_token: nil))

      assert {:error, %Error{error: :invalid_access_token}} =
               AccessToken.authorize(value: code.value)
    end

    test "does not authorize a cached agent token" do
      agent_token = cached(insert(:token, type: "agent_token"))

      assert {:error, %Error{error: :invalid_access_token}} =
               AccessToken.authorize(value: agent_token.value)
    end
  end

  defp cached(token) do
    {:ok, token} = token |> to_oauth_schema() |> TokenStore.put()
    token
  end
end
