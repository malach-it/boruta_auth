defmodule Boruta.OauthTest.RevokeTest do
  use ExUnit.Case
  use Boruta.DataCase

  import Boruta.Factory
  import Mox

  alias Boruta.Ecto.TokenStore
  alias Boruta.Oauth
  alias Boruta.Oauth.ApplicationMock
  alias Boruta.Oauth.Error
  alias Boruta.Oauth.ResourceOwner
  alias Boruta.Oauth.Token
  alias Boruta.Support.ResourceOwners
  alias Boruta.Support.User

  setup :verify_on_exit!

  describe "revoke request" do
    setup do
      client = insert(:client)
      public_revoke_client = insert(:client, public_revoke: true, confidential: true)
      user = %User{}
      resource_owner = %ResourceOwner{sub: user.id, username: user.email}
      token = insert(:token,
        type: "access_token",
        client: client,
        scope: "scope",
        sub: resource_owner.sub
      )
      {:ok,
        client: client,
        public_revoke_client: public_revoke_client,
        token: token,
        resource_owner: resource_owner
      }
    end

    test "returns an error without params" do
      assert Oauth.revoke(%Plug.Conn{body_params: %{}}, ApplicationMock) == {:revoke_error, %Error{
        error: :invalid_request,
        error_description: "Request validation failed. Required properties client_id, token are missing at #.",
        status: :bad_request
      }}
    end

    test "returns an error with invalid basic header" do
      assert Oauth.revoke(%Plug.Conn{
        body_params: %{"token" => "token"},
        req_headers: [{"authorization", "Basic invalid_basic_header"}, {"other", "header"}]
      }, ApplicationMock) == {:revoke_error, %Error{
        error: :invalid_request,
        error_description: "Given credentials are invalid.",
        status: :bad_request
      }}
    end

    test "returns an error with invalid client_id/secret", %{client: client} do
      %{req_headers: [{"authorization", authorization_header}]} = using_basic_auth(client.id, "bad_secret")

      assert Oauth.revoke(%Plug.Conn{
        body_params: %{"token" => "token"},
        req_headers: [{"authorization", authorization_header}, {"other", "header"}]
      }, ApplicationMock) == {:revoke_error, %Error{
        error: :invalid_client,
        error_description: "Invalid client_id or client_secret.",
        status: :unauthorized
      }}
    end

    test "returns an error with invalid client_id/secret in body", %{client: client} do
      assert Oauth.revoke(%Plug.Conn{
        body_params: %{"token" => "token", "client_id" => client.id, "secret" => "bad_secret"},
        req_headers: [{"first", "header"}, {"other", "header"}]
      }, ApplicationMock) == {:revoke_error, %Error{
        error: :invalid_client,
        error_description: "Invalid client_id or client_secret.",
        status: :unauthorized
      }}
    end

    test "revoke token by value if token is active", %{client: client, token: token, resource_owner: resource_owner} do
      ResourceOwners
      |> expect(:get_by, 3, fn(_params) -> {:ok, resource_owner} end)

      %{req_headers: [{"authorization", authorization_header}]} = using_basic_auth(client.id, client.secret)

      case Oauth.revoke(%Plug.Conn{
        body_params: %{"token" => token.value},
        req_headers: [{"authorization", authorization_header}]
      }, ApplicationMock) do
        {:revoke_success, revoked_token} ->
          assert Boruta.AccessTokensAdapter.get_by(value: token.value).revoked_at
          assert revoked_token.revoked_at
        _ -> assert false
      end
    end

    test "revoke token by refresh token if token is active", %{client: client, token: token, resource_owner: resource_owner} do
      ResourceOwners
      |> expect(:get_by, 3, fn(_params) -> {:ok, resource_owner} end)

      %{req_headers: [{"authorization", authorization_header}]} = using_basic_auth(client.id, client.secret)

      case Oauth.revoke(%Plug.Conn{
        body_params: %{"token" => token.refresh_token},
        req_headers: [{"authorization", authorization_header}]
      }, ApplicationMock) do
        {:revoke_success, revoked_token} ->
          assert Boruta.AccessTokensAdapter.get_by(value: token.value).revoked_at
          assert revoked_token.revoked_at
        _ -> assert false
      end
    end

    test "revoke token by value if token is active with token hint", %{client: client, token: token, resource_owner: resource_owner} do
      ResourceOwners
      |> expect(:get_by, 3, fn(_params) -> {:ok, resource_owner} end)

      %{req_headers: [{"authorization", authorization_header}]} = using_basic_auth(client.id, client.secret)

      case Oauth.revoke(%Plug.Conn{
        body_params: %{"token" => token.value, "token_type_hint" => "refresh_token"},
        req_headers: [{"authorization", authorization_header}]
      }, ApplicationMock) do
        {:revoke_success, revoked_token} ->
          assert Boruta.AccessTokensAdapter.get_by(value: token.value).revoked_at
          assert revoked_token.revoked_at
        _ -> assert false
      end
    end

    test "revoke token by refresh token if token is active with token hint", %{client: client, token: token, resource_owner: resource_owner} do
      ResourceOwners
      |> expect(:get_by, 3, fn(_params) -> {:ok, resource_owner} end)

      %{req_headers: [{"authorization", authorization_header}]} = using_basic_auth(client.id, client.secret)

      case Oauth.revoke(%Plug.Conn{
        body_params: %{"token" => token.refresh_token, "token_type_hint" => "refresh_token"},
        req_headers: [{"authorization", authorization_header}]
      }, ApplicationMock) do
        {:revoke_success, revoked_token} ->
          assert Boruta.AccessTokensAdapter.get_by(value: token.value).revoked_at
          assert revoked_token.revoked_at
        _ ->
          assert false
      end
    end

    test "revoke agent token by value if token is active", %{client: client, resource_owner: resource_owner} do
      agent_token = insert(:token,
        type: "agent_token",
        client: client,
        scope: "scope",
        sub: resource_owner.sub
      )

      ResourceOwners
      |> expect(:get_by, 3, fn(_params) -> {:ok, resource_owner} end)

      %{req_headers: [{"authorization", authorization_header}]} = using_basic_auth(client.id, client.secret)

      case Oauth.revoke(%Plug.Conn{
        body_params: %{"token" => agent_token.value},
        req_headers: [{"authorization", authorization_header}]
      }, ApplicationMock) do
        {:revoke_success, revoked_token} ->
          assert Boruta.AgentTokensAdapter.get_by(value: agent_token.value).revoked_at
          assert revoked_token.revoked_at
        _ -> assert false
      end
    end

    test "revoke agent token by refresh token if token is active", %{client: client, resource_owner: resource_owner} do
      agent_token = insert(:token,
        type: "agent_token",
        client: client,
        scope: "scope",
        sub: resource_owner.sub
      )

      ResourceOwners
      |> expect(:get_by, 3, fn(_params) -> {:ok, resource_owner} end)

      %{req_headers: [{"authorization", authorization_header}]} = using_basic_auth(client.id, client.secret)

      case Oauth.revoke(%Plug.Conn{
        body_params: %{"token" => agent_token.refresh_token, "token_type_hint" => "refresh_token"},
        req_headers: [{"authorization", authorization_header}]
      }, ApplicationMock) do
        {:revoke_success, revoked_token} ->
          assert Boruta.AgentTokensAdapter.get_by(value: agent_token.value).revoked_at
          assert revoked_token.revoked_at
        _ ->
          assert false
      end
    end

    test "returns success if token does not exist", %{client: client} do
      %{req_headers: [{"authorization", authorization_header}]} = using_basic_auth(client.id, client.secret)

      assert {:revoke_success, nil} = Oauth.revoke(%Plug.Conn{
        body_params: %{"token" => "unknown_token"},
        req_headers: [{"authorization", authorization_header}]
      }, ApplicationMock)
    end

    test "revoke token if client has public revocation", %{
      public_revoke_client: client,
      resource_owner: resource_owner
    } do
      token = insert(:token, client: client, scope: "scope", sub: resource_owner.sub)

      ResourceOwners
      |> expect(:get_by, 3, fn(_params) -> {:ok, resource_owner} end)

      assert {:revoke_success, revoked_token} = Oauth.revoke(%Plug.Conn{
        body_params: %{"token" => token.value, "client_id" => client.id},
      }, ApplicationMock)
      assert Boruta.AccessTokensAdapter.get_by(value: token.value).revoked_at
      assert revoked_token.revoked_at
    end

    test "public revocation without a secret leaves another client's token active", %{
      public_revoke_client: client,
      token: token,
      resource_owner: resource_owner
    } do
      stub(ResourceOwners, :get_by, fn _params -> {:ok, resource_owner} end)

      conn = %Plug.Conn{body_params: %{"token" => token.value, "client_id" => client.id}}

      assert {:revoke_success, nil} = Oauth.revoke(conn, ApplicationMock)
      assert_unrevoked(token, Boruta.AccessTokensAdapter)
    end

    test "public revocation without a secret leaves another client's refresh token active", %{
      public_revoke_client: client,
      token: token,
      resource_owner: resource_owner
    } do
      stub(ResourceOwners, :get_by, fn _params -> {:ok, resource_owner} end)

      conn = %Plug.Conn{
        body_params: %{
          "token" => token.refresh_token,
          "token_type_hint" => "refresh_token",
          "client_id" => client.id
        }
      }

      assert {:revoke_success, nil} = Oauth.revoke(conn, ApplicationMock)
      assert_unrevoked(token, Boruta.AccessTokensAdapter)
    end

    test "revoking the client's own token twice succeeds", %{
      client: client,
      token: token,
      resource_owner: resource_owner
    } do
      stub(ResourceOwners, :get_by, fn _params -> {:ok, resource_owner} end)
      conn = revoke_conn(client, token.value)

      assert {:revoke_success, first} = Oauth.revoke(conn, ApplicationMock)
      assert first.revoked_at
      assert {:revoke_success, second} = Oauth.revoke(conn, ApplicationMock)
      assert second.revoked_at
      assert Repo.get!(Boruta.Ecto.Token, token.id).revoked_at
    end

    test "rejects a client without the revoke grant even for its own token" do
      client = insert(:client, confidential: true, supported_grant_types: ["client_credentials"])
      token = insert(:token, client: client)

      assert {:revoke_error, %Error{error: :unsupported_grant_type}} =
               Oauth.revoke(revoke_conn(client, token.value), ApplicationMock)

      assert_unrevoked(token, Boruta.AccessTokensAdapter)
    end
  end

  describe "revocation by another confidential client" do
    for {type, adapter} <- [
          {"access_token", Boruta.AccessTokensAdapter},
          {"agent_token", Boruta.AgentTokensAdapter}
        ],
        field <- [:value, :refresh_token],
        hint <- [nil, "access_token", "refresh_token"] do
      test "leaves #{type} active by #{field} with hint #{inspect(hint)}" do
        client = insert(:client, confidential: true)
        token = insert(:token, type: unquote(type))
        conn = revoke_conn(client, Map.fetch!(token, unquote(field)), unquote(hint))

        assert {:revoke_success, nil} = Oauth.revoke(conn, ApplicationMock)
        assert_unrevoked(token, unquote(adapter))
      end
    end

    test "leaves a prewarmed cached token active in both cache keys and database" do
      client = insert(:client, confidential: true)
      token = insert(:token, type: "access_token")

      # Warm TokenStore before the cross-client revocation attempt
      assert %Token{id: token_id} =
               Boruta.AccessTokensAdapter.get_by(value: token.value)

      assert token_id == token.id

      conn = revoke_conn(client, token.value)
      assert {:revoke_success, nil} = Oauth.revoke(conn, ApplicationMock)

      assert {:ok, cached_by_value} = TokenStore.get([value: token.value], ["access_token"])

      assert {:ok, cached_by_refresh} =
               TokenStore.get([refresh_token: token.refresh_token], ["access_token"])

      assert cached_by_value.id == token.id
      assert is_nil(cached_by_value.revoked_at)
      assert is_nil(cached_by_value.refresh_token_revoked_at)
      assert cached_by_refresh.id == token.id
      assert is_nil(cached_by_refresh.revoked_at)
      assert is_nil(cached_by_refresh.refresh_token_revoked_at)
      assert_unrevoked(token, Boruta.AccessTokensAdapter)
    end
  end

  defp assert_unrevoked(token, adapter) do
    stored = Repo.get!(Boruta.Ecto.Token, token.id)
    cached = adapter.get_by(value: token.value)

    assert is_nil(stored.revoked_at)
    assert is_nil(stored.refresh_token_revoked_at)
    assert is_nil(cached.revoked_at)
    assert is_nil(cached.refresh_token_revoked_at)
  end

  defp revoke_conn(client, value, hint \\ nil) do
    %{req_headers: headers} = using_basic_auth(client.id, client.secret)
    params = %{"token" => value}
    params = if hint, do: Map.put(params, "token_type_hint", hint), else: params
    %Plug.Conn{body_params: params, req_headers: headers}
  end

  defp using_basic_auth(username, password) do
    authorization_header = "Basic " <> Base.encode64("#{username}:#{password}")
    %{req_headers: [{"authorization", authorization_header}]}
  end
end
