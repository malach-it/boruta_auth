defmodule Boruta.Ecto.CodesTest do
  use Boruta.DataCase

  import Boruta.Factory
  import Boruta.Ecto.OauthMapper, only: [to_oauth_schema: 1]

  alias Boruta.Ecto.Codes
  alias Boruta.Ecto.TokenStore
  alias Boruta.Oauth

  @redirect_uri "https://redirect.uri"

  describe "get_by/1 with value and redirect_uri" do
    test "returns a cached code" do
      code =
        cached(insert(:token, type: "code", refresh_token: nil, redirect_uri: @redirect_uri))

      assert %Oauth.Token{type: "code", value: value} =
               Codes.get_by(value: code.value, redirect_uri: @redirect_uri)

      assert value == code.value
    end

    test "returns a code from the database" do
      code = insert(:token, type: "code", refresh_token: nil, redirect_uri: @redirect_uri)

      assert %Oauth.Token{type: "code", value: value} =
               Codes.get_by(value: code.value, redirect_uri: @redirect_uri)

      assert value == code.value
    end

    test "does not return a cached access token" do
      access_token = cached(insert(:token, type: "access_token", redirect_uri: @redirect_uri))

      refute Codes.get_by(value: access_token.value, redirect_uri: @redirect_uri)
    end
  end

  defp cached(token) do
    {:ok, token} = token |> to_oauth_schema() |> TokenStore.put()
    token
  end
end
