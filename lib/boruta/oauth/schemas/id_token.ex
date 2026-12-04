defmodule Boruta.Oauth.IdToken do
  @moduledoc """
  OpenID Connect id token schema and utilities
  """

  import Boruta.Config, only: [resource_owners: 0, issuer: 0]

  alias Boruta.Did
  alias Boruta.Oauth
  alias Boruta.Oauth.Client

  @type claim_definition :: map()

  @type claims ::
          %{
            String.t() => term() | claims()
          }
          | %{
              String.t() => claim_definition() | claims()
            }

  @type tokens :: %{
          optional(:code) => %Oauth.Token{
            sub: String.t(),
            client: Oauth.Client.t(),
            inserted_at: DateTime.t(),
            scope: String.t()
          },
          optional(:token) => %Oauth.Token{
            sub: String.t(),
            client: Oauth.Client.t(),
            inserted_at: DateTime.t(),
            scope: String.t()
          },
          optional(:base_token) => %Oauth.Token{
            sub: String.t(),
            client: Oauth.Client.t(),
            inserted_at: DateTime.t(),
            scope: String.t()
          }
        }

  @spec generate(tokens :: tokens(), nonce :: String.t()) :: id_token :: Oauth.Token.t()
  def generate(tokens, nonce) do
    {base_token, payload} = payload(tokens, nonce, %{})

    value = Client.Crypto.id_token_sign(payload, base_token.client)
    %{base_token | type: "id_token", value: value}
  end

  @doc "Signs an ID token containing claims from a validated verifiable presentation."
  @spec sign_presentation(Oauth.Token.t(), [map()]) :: {:ok, String.t()} | {:error, String.t()}
  def sign_presentation(%Oauth.Token{client: client, sub: sub, nonce: nonce}, credential_claims) do
    now = System.os_time(:second)

    payload =
      client
      |> standard_claims(sub, now, now)
      |> maybe_put_nonce(nonce)
      |> Map.put("presented_credentials", credential_claims)

    case Client.Crypto.id_token_sign(payload, client) do
      jwt when is_binary(jwt) -> {:ok, jwt}
      {:error, _reason} = error -> error
    end
  end

  defp payload(%{code: code} = tokens, nonce, acc) do
    tokens
    |> Map.put(:base_token, code)
    |> Map.delete(:code)
    |> payload(nonce, Map.put(acc, "c_hash", Client.Crypto.hash(code.value, code.client)))
  end

  defp payload(%{token: token} = tokens, nonce, acc) do
    tokens
    |> Map.put(:base_token, token)
    |> Map.delete(:token)
    |> payload(nonce, Map.put(acc, "at_hash", Client.Crypto.hash(token.value, token.client)))
  end

  defp payload(%{base_token: base_token}, nonce, acc) do
    {base_token, Map.merge(acc, payload(base_token, nonce))}
  end

  defp payload(
         %Oauth.Token{
           sub: sub,
           client: client,
           inserted_at: inserted_at,
           scope: scope,
           resource_owner: resource_owner
         },
         nonce
       ) do
    iat = DateTime.to_unix(inserted_at)

    auth_time =
      case resource_owner.last_login_at do
        nil -> :os.system_time(:seconds)
        last_login_at -> DateTime.to_unix(last_login_at)
      end

    resource_owners().claims(%{resource_owner | client_id: client.id}, scope)
    |> Map.merge(format_claims(resource_owner.extra_claims))
    |> Map.merge(standard_claims(client, sub, iat, auth_time))
    |> maybe_put_nonce(nonce)
  end

  defp standard_claims(client, sub, iat, auth_time) do
    %{
      "sub" => sub,
      "iss" => Did.controller(client.did) || issuer(),
      "aud" => client.id,
      "iat" => iat,
      "auth_time" => auth_time,
      "exp" => iat + client.id_token_ttl
    }
  end

  # Only include nonce claim in id_token if it was provided in the authorization request.
  # Per OIDC Core spec section 2, the nonce claim is optional and should only be present
  # if a nonce was sent in the authentication request. Including an empty nonce causes
  # validation failures with some OIDC relying parties (e.g., AWS ALB).
  defp maybe_put_nonce(claims, nonce) when nonce in [nil, ""], do: claims
  defp maybe_put_nonce(claims, nonce), do: Map.put(claims, "nonce", nonce)

  @doc """
  Format claims according to either a claim value or a claim definition.

  Claim definitions contain the "display" and "value" reserved words helping the formatting.
  """
  @spec format_claims(claims :: claims()) :: claims()
  def format_claims(claims) do
    Enum.map(claims, &format_claim/1)
    |> Enum.reject(&is_nil/1)
    |> Enum.into(%{})
  end

  defp format_claim({_key, %{"display" => false}}), do: nil

  defp format_claim({key, %{"display" => []} = value}), do: {key, value["value"]}

  defp format_claim({key, %{"display" => attributes} = value}) when is_list(attributes),
    do: {key, Map.take(value, ["value"] ++ attributes)}

  defp format_claim({key, %{"value" => value}}), do: {key, value}

  defp format_claim(claim), do: claim
end
