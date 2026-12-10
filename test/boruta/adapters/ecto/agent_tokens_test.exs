defmodule Boruta.Ecto.AgentTokensTest do
  use Boruta.DataCase

  import Boruta.Factory
  import Boruta.Ecto.OauthMapper, only: [to_oauth_schema: 1]

  alias Boruta.Ecto.AgentTokens
  alias Boruta.Ecto.TokenStore
  alias Boruta.Oauth

  describe "get_by/1 with value" do
    test "returns a cached agent token" do
      agent_token = cached(insert(:token, type: "agent_token"))

      assert %Oauth.Token{type: "agent_token", value: value} =
               AgentTokens.get_by(value: agent_token.value)

      assert value == agent_token.value
    end

    test "returns an agent token from the database" do
      agent_token = insert(:token, type: "agent_token")

      assert %Oauth.Token{type: "agent_token", value: value} =
               AgentTokens.get_by(value: agent_token.value)

      assert value == agent_token.value
    end

    test "does not return a cached code" do
      code = cached(insert(:token, type: "code", refresh_token: nil))

      refute AgentTokens.get_by(value: code.value)
    end

    test "does not return a cached access token" do
      access_token = cached(insert(:token, type: "access_token"))

      refute AgentTokens.get_by(value: access_token.value)
    end
  end

  describe "get_by/1 with refresh_token" do
    test "returns a cached agent token" do
      agent_token = cached(insert(:token, type: "agent_token"))

      assert %Oauth.Token{type: "agent_token", value: value} =
               AgentTokens.get_by(refresh_token: agent_token.refresh_token)

      assert value == agent_token.value
    end

    test "does not return a cached access token" do
      access_token = cached(insert(:token, type: "access_token"))

      refute AgentTokens.get_by(refresh_token: access_token.refresh_token)
    end
  end

  defp cached(token) do
    {:ok, token} = token |> to_oauth_schema() |> TokenStore.put()
    token
  end
end
