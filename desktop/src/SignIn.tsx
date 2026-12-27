import { Image, Scroll, signal, Text, View } from "nsh";
import { Button } from "nsh/base";
import { changeLanguage, t } from "./language";
import type { Model } from "./model";
import type { Choosing } from "./service";
import { Action, Field, interactive, Title } from "./ui/Controls";
import { Icon } from "./ui/Icon";
import tern from "./ui/tern.svg";

export function SignIn(props: { model: Model }) {
  const model = props.model;
  const tenant = signal("");
  const login = signal("");
  const password = signal("");
  const mfa = signal("");
  const code = signal("");
  const incomplete = () => !tenant().trim() || (model.sso() ? !code().trim() : !login().trim() || !password());

  function submit() {
    if (incomplete()) return;
    const token = mfa().trim() || undefined;
    const request = model.sso()
      ? model.send({ action: "finish_sso", code: code().trim(), mfa: token })
      : model.send({ action: "sign_in", tenant: tenant().trim(), login: login().trim(), password: password(), code: token });
    code.set("");
    password.set("");
    mfa.set("");
    return request;
  }

  return (
    <Scroll class="flex-1">
      <View class="items-center px-6 pt-4 pb-6">
        <View class="max-w-[360px] w-full gap-3">
          <View class="items-center pb-1 gap-1">
            <Image src={tern} class="size-12" />
            <Text class="font-semibold text-foreground text-2xl">
              {model.sso() ? t("完成单点登录", "Complete sign-in") : t("登录组织", "Sign in to your organization")}
            </Text>
          </View>
          <If when={!model.sso()}>
            <Field label={t("组织 ID", "Organization ID")} value={tenant} />
            <Field label={t("账号", "Account")} value={login} />
            <Field label={t("密码", "Password")} masked value={password} onSubmit={submit} />
          </If>
          <If when={model.sso()}>
            <Field label={t("浏览器返回的一次性授权码", "One-time code from your browser")} masked value={code} onSubmit={submit} />
          </If>
          <Field label={t("动态验证码（如已启用）", "Authenticator code (if enabled)")} value={mfa} onSubmit={submit} />
          <Action label={t("登录", "Sign in")} variant="primary" disabled={incomplete()} busy={model.busy()} onPress={submit} />
          <If when={!model.sso()}>
            <Action label={t("企业单点登录", "Use single sign-on")} disabled={model.busy() || !tenant().trim()}
              onPress={() => model.send({ action: "start_sso", tenant: tenant().trim() })} />
          </If>
          <If when={model.sso()}>
            <Action label={t("取消", "Cancel")} disabled={model.busy()} onPress={() => {
              code.set("");
              mfa.set("");
              return model.send({ action: "sign_out" });
            }} />
          </If>
          <Action variant="quiet" label={t("English", "简体中文")} onPress={changeLanguage} />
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
        <Title title={t("选择网络", "Choose a network")}>
          <Action variant="quiet" label={t("退出账号", "Sign out")} onPress={() => model.send({ action: "sign_out" })} />
        </Title>
        <Text class="text-[15px] text-muted-foreground">{props.account.organization} / {props.account.login}</Text>
        <If when={!props.account.networks.length}>
          <Text class="text-foreground text-sm">{t("暂无可加入的网络，请联系管理员。", "Ask the administrator for access to a network.")}</Text>
        </If>
        <Each of={props.account.networks} key={network => network.id}>
          {network => (
            <Button class={interactive + " p-3 border border-border hover:bg-accent"}
              disabled={model.busy()} onPress={() => model.send({ action: "join", network: network().id })}>
              <Icon name="globe" color="primary" size={21} />
              <Text class="text-base flex-1 font-medium text-foreground">{network().name}</Text>
              <Text class="text-primary text-sm">
                {model.pending() === network().id ? t("查看审批结果", "Check approval") : t("加入", "Join")}
              </Text>
              <Icon name="next" color="primary" />
            </Button>
          )}
        </Each>
        <If when={model.pending()}>
          <Text class="text-muted-foreground text-sm">{t("等待管理员批准入网申请。", "Your request is waiting for approval.")}</Text>
        </If>
      </View>
    </Scroll>
  );
}
