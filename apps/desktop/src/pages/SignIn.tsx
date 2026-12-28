import { effect, Image, Scroll, signal, Text, untracked, View } from "nsh";
import { Button } from "nsh/base";
import { changeLanguage, t } from "../lib/language";
import type { Model } from "../lib/model";
import type { Choosing } from "../lib/service";
import { Action, Field, interactive, Title } from "../ui/Controls";
import { Icon } from "../ui/Icon";
import tern from "../ui/tern.svg";

export function SignIn(props: { model: Model }) {
  const model = props.model;
  const editing = signal(!model.signedOut()?.configured);
  const advanced = signal(false);
  const server = signal(model.signedOut()?.server ?? "");
  const grpc = signal(model.signedOut()?.grpc ?? "");
  const ca = signal("");
  const login = signal("");
  const password = signal("");
  const mfa = signal("");
  const code = signal("");
  const answer = signal("");
  const passwordStep = () => !model.sso() && !model.mfa();

  let previousServer = server();
  effect(() => {
    const current = server();
    if (current !== previousServer && !untracked(advanced)) grpc.set("");
    previousServer = current;
  });

  async function saveServer() {
    if (!await model.configureServer(server(), grpc(), ca())) return;
    login.set("");
    password.set("");
    mfa.set("");
    code.set("");
    answer.set("");
    editing.set(false);
  }

  function incomplete() {
    if (model.mfa()) return !/^\d{6}$/.test(mfa().trim());
    if (model.sso()) return !code().trim() || Boolean(mfa().trim() && !/^\d{6}$/.test(mfa().trim()));
    return !login().trim() || !password() || Boolean(model.captcha() && !answer().trim());
  }

  async function submit() {
    if (model.busy() || incomplete()) return;
    const token = mfa().trim();
    mfa.set("");
    if (model.mfa()) return model.send({ action: "login_mfa", code: token });
    if (model.sso()) {
      const authorization = code().trim();
      code.set("");
      return model.send({ action: "finish_sso", code: authorization, mfa: token || undefined });
    }
    const image = model.captcha();
    await model.send({
      action: "sign_in", login: login().trim(), password: password(),
      captcha_id: image?.id, captcha_answer: image ? answer().trim() : undefined,
    });
    answer.set("");
    if (!model.captcha() || model.fault() === 401) password.set("");
  }

  return (
    <Scroll class="flex-1">
      <View class="items-center px-6 pt-4 pb-6">
        <View class="max-w-[360px] w-full gap-2">
          <View class="items-center pb-1 gap-1">
            <If when={!model.captcha()}><Image src={tern} class="size-12" /></If>
            <Text class="font-semibold text-foreground text-2xl">
              {editing() ? t("serverSettings") : model.sso() ? t("completeSignIn") : t("signInToYourOrganization")}
            </Text>
          </View>
          <Text class="text-sm text-muted-foreground">{model.signedOut()?.server}</Text>
          <If when={passwordStep() && model.signedOut()?.configured}>
            <Action variant="quiet" label={editing() ? t("cancel") : t("serverSettings")} disabled={model.busy()}
              onPress={() => {
                server.set(model.signedOut()?.server ?? "");
                grpc.set("");
                ca.set("");
                advanced.set(false);
                editing.set(!editing());
              }} />
          </If>
          <If when={editing()}>
            <Field label={t("serverUrl")} value={server} onSubmit={saveServer} />
            <Action variant="quiet" label={advanced() ? t("hideAdvanced") : t("advancedOptions")}
              onPress={() => advanced.set(!advanced())} />
            <If when={advanced()}>
              <Field label={t("controlOverride")} value={grpc} />
              <Field label={t("caOverride")} multiline value={ca} />
            </If>
            <Action label={t("saveServer")} variant="primary" disabled={!server().trim()}
              busy={model.busy()} onPress={saveServer} />
          </If>
          <If when={!editing() && passwordStep()}>
            <Field label={t("account")} value={login} />
            <Field label={t("password")} masked value={password} onSubmit={submit} />
            <If when={model.captcha()}>{image => (
              <View class="gap-1.5">
                <View class="flex-row items-center justify-between gap-2 flex-wrap">
                  <Image style={{ width: 180, height: 56 }} fadeDuration={0}
                    accessibilityLabel={t("captchaImage")}
                    src={"data:image/svg+xml," + encodeURIComponent(image().svg)} />
                  <Action label={t("refreshCaptcha")} variant="quiet" disabled={model.busy()}
                    onPress={() => {
                      answer.set("");
                      return model.send({ action: "fetch_captcha" });
                    }} />
                </View>
                <Field label={t("captchaAnswer")} value={answer} onSubmit={submit} />
              </View>
            )}</If>
          </If>
          <If when={model.sso()}>
            <Field label={t("oneTimeCodeFromYourBrowser")} masked value={code} onSubmit={submit} />
          </If>
          <If when={model.mfa() || model.sso()}>
            <Field label={model.mfa() ? t("authenticatorCode") : t("authenticatorCodeIfEnabled")}
              value={mfa} onSubmit={submit} />
          </If>
          <If when={!editing()}>
            <Action label={t("signIn")} variant="primary" disabled={incomplete()} busy={model.busy()} onPress={submit} />
          </If>
          <If when={!editing() && passwordStep()}>
            <Action label={t("useSingleSignOn")} disabled={model.busy()}
              onPress={() => {
                password.set("");
                answer.set("");
                mfa.set("");
                return model.send({ action: "start_sso" });
              }} />
          </If>
          <If when={!passwordStep()}>
            <Action label={t("cancel")} disabled={model.busy()} onPress={() => {
              code.set("");
              mfa.set("");
              return model.send({ action: "sign_out" });
            }} />
          </If>
          <Action variant="quiet" label={t("languageShort")} onPress={changeLanguage} />
        </View>
      </View>
    </Scroll>
  );
}

export function ChooseNetwork(props: { model: Model; account: Choosing }) {
  const model = props.model;
  return (
    <Scroll class="flex-1">
      <View class="gap-4 p-6">
        <Title title={t("chooseANetwork")}>
          <Action variant="quiet" label={t("signOut")} onPress={() => model.send({ action: "sign_out" })} />
        </Title>
        <Text class="text-[15px] text-muted-foreground">{props.account.organization} / {props.account.login}</Text>
        <If when={!props.account.networks.length}>
          <Text class="text-foreground text-sm">{t("noAvailableNetworks")}</Text>
        </If>
        <Each of={props.account.networks} key={network => network.id}>
          {network => (
            <Button class={interactive + " p-3 border border-border hover:bg-accent"}
              disabled={model.busy()} onPress={() => model.send({ action: "join", network: network().id })}>
              <Icon name="globe" color="primary" size={21} />
              <Text class="text-base flex-1 font-medium text-foreground">{network().name}</Text>
              <Text class="text-primary text-sm">
                {model.pending() === network().id ? t("checkApproval") : t("join")}
              </Text>
              <Icon name="next" color="primary" />
            </Button>
          )}
        </Each>
        <If when={model.pending()}>
          <Text class="text-muted-foreground text-sm">{t("yourRequestIsWaitingForApproval")}</Text>
        </If>
      </View>
    </Scroll>
  );
}
