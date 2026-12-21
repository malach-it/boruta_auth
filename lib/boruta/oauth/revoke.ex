defmodule Boruta.Oauth.Revoke do
  @moduledoc """
  Access token revocation
  """

  alias Boruta.Oauth.Authorization
  alias Boruta.Oauth.Client
  alias Boruta.Oauth.RevokeRequest
  alias Boruta.Oauth.Token

  @doc """
  Revokes token according to the given `Boruta.Oauth.RevokeRequest`
  ## Examples
      iex> token(%RevokeRequest{
        client_id: "client_id",
        client_secret: "client_secret",
        token: "token"
      })
      :ok
  """
  @spec token(request :: RevokeRequest.t()) ::
          {:ok, token :: Boruta.Oauth.Token.t() | nil}
          | {:error, error :: Boruta.Oauth.Error.t()}
          | {:error, error :: String.t()}
  def token(%RevokeRequest{
        client_id: client_id,
        client_authentication: client_source,
        token: value,
        token_type_hint: token_type_hint
      }) do
    with {:ok, %Client{id: authenticated_client_id}} <-
           Authorization.Client.authorize(
             id: client_id,
             source: client_source,
             grant_type: "revoke"
           ) do
      case token_adapter(token_type_hint, value, authenticated_client_id) do
        {adapter, token} ->
          adapter.revoke(token)

        nil ->
          # Return success for unknown tokens and tokens issued to another client.
          {:ok, nil}
      end
    end
  end

  defp token_adapter("refresh_token", value, client_id) do
    find_token(:refresh_token, value, client_id) ||
      find_token(:value, value, client_id)
  end

  defp token_adapter(_token_type_hint, value, client_id) do
    find_token(:value, value, client_id) ||
      find_token(:refresh_token, value, client_id)
  end

  defp find_token(field, value, client_id) do
    access_token(field, value, client_id) || agent_token(field, value, client_id)
  end

  defp access_token(field, value, client_id),
    do: token(Boruta.AccessTokensAdapter, "access_token", [{field, value}], client_id)

  defp agent_token(field, value, client_id),
    do: token(Boruta.AgentTokensAdapter, "agent_token", [{field, value}], client_id)

  defp token(adapter, type, params, client_id) do
    case adapter.get_by(params) do
      %Token{type: ^type, client: %Client{id: ^client_id}} = token when not is_nil(client_id) ->
        {adapter, token}

      _ ->
        nil
    end
  end
end
