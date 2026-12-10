defmodule Boruta.Ecto.AccessTokensTest do
  use Boruta.DataCase

  import Boruta.Factory
  import Boruta.Ecto.OauthMapper, only: [to_oauth_schema: 1]

  alias Boruta.Ecto.AccessTokens
  alias Boruta.Ecto.TokenStore
  alias Boruta.Oauth

  describe "get_by/1 with value" do
    test "returns a cached access token" do
      access_token = cached(insert(:token, type: "access_token"))

      assert %Oauth.Token{type: "access_token", value: value} =
               AccessTokens.get_by(value: access_token.value)

      assert value == access_token.value
    end

    test "returns an access token from the database" do
      access_token = insert(:token, type: "access_token")

      assert %Oauth.Token{type: "access_token", value: value} =
               AccessTokens.get_by(value: access_token.value)

      assert value == access_token.value
    end

    test "does not return a cached code" do
      code = cached(insert(:token, type: "code", refresh_token: nil))

      refute AccessTokens.get_by(value: code.value)
    end

    test "does not return a cached preauthorized code" do
      code = cached(insert(:token, type: "preauthorized_code", refresh_token: nil))

      refute AccessTokens.get_by(value: code.value)
    end

    test "does not return a cached agent token" do
      agent_token = cached(insert(:token, type: "agent_token"))

      refute AccessTokens.get_by(value: agent_token.value)
    end
  end

  describe "get_by/1 with refresh_token" do
    test "returns a cached access token" do
      access_token = cached(insert(:token, type: "access_token"))

      assert %Oauth.Token{type: "access_token", value: value} =
               AccessTokens.get_by(refresh_token: access_token.refresh_token)

      assert value == access_token.value
    end

    test "does not return a cached agent token" do
      agent_token = cached(insert(:token, type: "agent_token"))

      refute AccessTokens.get_by(refresh_token: agent_token.refresh_token)
    end
  end

  defp cached(token) do
    {:ok, token} = token |> to_oauth_schema() |> TokenStore.put()
    token
  end
end
